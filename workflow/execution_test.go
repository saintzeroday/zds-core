package workflow

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/pkg/execution"
)

func TestIsolatedExecutionFailsClosed(t *testing.T) {
	a := &IsolatedExecutionAction{}
	if _, err := a.Execute(context.Background(), ActionConfig{TenantID: 1, Config: map[string]string{"task_id": "one"}}); err == nil {
		t.Fatal("missing resolver simulated success")
	}
	called := false
	a.Resolve = func(_ context.Context, tenant int64, id string) (*execution.Manager, execution.TaskSpec, error) {
		called = true
		if tenant != 2 || id != "one" {
			t.Error("resolver scope changed")
		}
		return nil, execution.TaskSpec{TenantID: 3, TaskID: id}, nil
	}
	if _, err := a.Execute(context.Background(), ActionConfig{TenantID: 2, Config: map[string]string{"task_id": "one"}}); err == nil || !called {
		t.Fatal("wrong-tenant task accepted")
	}
	reg := NewActionRegistry()
	reg.Register("execute_isolated", a)
	if reg.Get("execute_isolated") != a {
		t.Fatal("action not integrated with existing registry")
	}
}

// Only exercises workflow result gating; real isolation is covered by the
// explicitly opted-in execution package live test and CLI validation.
type workflowTestBackend struct {
	execution.Backend
	destroyed bool
}

func (*workflowTestBackend) Name() string                                    { return "local-container" }
func (*workflowTestBackend) Check(context.Context, execution.TaskSpec) error { return nil }
func (*workflowTestBackend) Create(context.Context, execution.TaskSpec) (execution.ExecutionEnvironment, error) {
	return execution.ExecutionEnvironment{ID: "fixture"}, nil
}
func (*workflowTestBackend) Start(context.Context, execution.ExecutionEnvironment) error { return nil }
func (*workflowTestBackend) Execute(context.Context, execution.ExecutionEnvironment, execution.Command, int) (execution.CommandResult, error) {
	return execution.CommandResult{}, nil
}
func (b *workflowTestBackend) Destroy(context.Context, execution.ExecutionEnvironment) error {
	b.destroyed = true
	return nil
}
func TestIsolatedOutputCannotBecomeWorkflowSuccess(t *testing.T) {
	image := "sha256:" + strings.Repeat("a", 64)
	limits := execution.DefaultLimits()
	validation := []execution.Validation{{Name: "check", Command: execution.Command{Argv: []string{"true"}}}}
	p := execution.Policy{Version: "v1", TenantID: 1, TaskID: "task", Backend: "local-container", Images: []string{image}, Max: limits, Shell: true, Validation: validation}
	g, err := execution.NewGuardian(p)
	if err != nil {
		t.Fatal(err)
	}
	b := &workflowTestBackend{}
	m, err := execution.NewManager(g, executionJournalTestSink{}, b)
	if err != nil {
		t.Fatal(err)
	}
	s := execution.TaskSpec{TaskID: "task", TenantID: 1, WorkerID: "worker", WorkerRole: "coder", Backend: p.Backend, Image: image, Limits: limits, Capabilities: execution.CapabilityPolicy{Shell: true, Network: execution.NetworkPolicy{Mode: "offline"}}, Command: execution.Command{Argv: []string{"true"}}, Validation: validation}
	a := &IsolatedExecutionAction{Resolve: func(context.Context, int64, string) (*execution.Manager, execution.TaskSpec, error) { return m, s, nil }}
	r, err := a.Execute(context.Background(), ActionConfig{TenantID: 1, Config: map[string]string{"task_id": "task"}})
	if !errors.Is(err, execution.ErrApprovalRequired) || r == nil || !strings.Contains(r.Output, `"approval":"pending"`) || !b.destroyed {
		t.Fatalf("result %v err %v destroyed %v", r, err, b.destroyed)
	}
}
