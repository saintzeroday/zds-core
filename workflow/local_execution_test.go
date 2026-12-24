package workflow

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/store"
)

// This uses the real fixed subprocess, existing registry and store authority.
// The default HTTP engine is deliberately not changed by this opt-in adapter.
func TestLocalExecutionWorkflowAuthorityBoundary(t *testing.T) {
	db, _, _ := durableFixture(t)
	b, err := execution.NewLocalFixtureBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	command := execution.Command{Argv: []string{"sha256sum", "fixture.txt"}}
	validation := []execution.Validation{{Name: "fixture-readback", Command: command}}
	policy := execution.Policy{Version: "local-v1", TenantID: 1, TaskID: "workflow-local", Backend: b.Name(), Images: []string{b.Image()}, Max: execution.DefaultLimits(), Shell: true, Validation: validation}
	task := execution.TaskSpec{TaskID: policy.TaskID, TenantID: 1, WorkerID: "worker", WorkerRole: "fixture", Backend: b.Name(), Image: b.Image(), Capabilities: execution.CapabilityPolicy{Shell: true, Network: execution.NetworkPolicy{Mode: "offline"}}, Limits: policy.Max, Command: command, Validation: validation, Inputs: map[string][]byte{"fixture.txt": []byte("public workflow fixture")}, ExpectedArtifacts: []string{"sha256.txt"}}
	action := execution.ActionRequest{TenantID: 1, TaskID: task.TaskID, Kind: "execute", Target: "fixture.txt", Command: command}
	p, reviewer, _, err := db.NewSyntheticAuthority(store.SyntheticFixture{TenantID: 1, Principal: "owner", Subject: "worker", Reviewer: "reviewer", BudgetID: "local-budget", LimitUnits: 1, MaxReservationUnits: 1, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Policy: policy, Action: action})
	if err != nil {
		t.Fatal(err)
	}
	check := func(r store.SyntheticResult, err error) {
		t.Helper()
		if err != nil || r.Outcome != execution.Allow {
			t.Fatal(r, err)
		}
	}
	check(p.CreateBudget(context.Background()))
	check(p.Issue(context.Background(), store.SyntheticGrant{ID: "local-grant", Version: 1, TenantID: 1, Issuer: "owner", Subject: "worker", BudgetID: "local-budget", MaxUnits: 1, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), RequireApproval: true}, task, action))
	req := store.SyntheticRequest{Key: "workflow-request", GrantID: "local-grant", GrantVersion: 1, MaxUnits: 1, ApprovalID: "workflow-approval", Task: task, Action: action}
	h, err := p.NewLocalExecution(req, b, executionJournalTestSink{})
	if err != nil {
		t.Fatal(err)
	}
	a := &IsolatedExecutionAction{ResolveLocal: func(context.Context, int64, string) (*store.LocalExecution, error) { return h, nil }}
	reg := NewActionRegistry()
	reg.Register("execute_isolated", a)
	config := ActionConfig{TenantID: 1, Config: map[string]string{"task_id": task.TaskID}}
	for _, bad := range []ActionConfig{{TenantID: 2, Config: config.Config}, {TenantID: 1, Config: map[string]string{"task_id": "wrong"}}} {
		if _, err := reg.Get("execute_isolated").Execute(context.Background(), bad); !errors.Is(err, execution.ErrDenied) {
			t.Fatal("resolver scope widened", err)
		}
	}
	r, err := reg.Get("execute_isolated").Execute(context.Background(), config)
	if !errors.Is(err, execution.ErrApprovalRequired) || r == nil || !strings.Contains(r.Output, `"status":"awaiting_approval"`) {
		t.Fatal("approval did not pause", r, err)
	}
	check(reviewer.Approve(context.Background(), req, now.Add(time.Minute)))
	r, err = reg.Get("execute_isolated").Execute(context.Background(), config)
	if !errors.Is(err, execution.ErrApprovalRequired) || r == nil || !strings.Contains(r.Output, `"status":"awaiting_review"`) || !strings.Contains(r.Output, `"exit_code":0`) {
		t.Fatal("approved action did not return real result pending review", r, err)
	}
	if _, err = reg.Get("execute_isolated").Execute(context.Background(), config); !errors.Is(err, execution.ErrDenied) {
		t.Fatal("workflow replayed", err)
	}
}
