package workflow

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/store"
)

// ExecutionResolver is implemented by trusted control-plane wiring. Resolve a
// task ID within cfg.TenantID, bind operator policy, and create a task-scoped
// Manager with durable evidence. Never parse authority from model/tool output.
type ExecutionResolver func(context.Context, int64, string) (*execution.Manager, execution.TaskSpec, error)

// IsolatedExecutionAction extends the existing workflow action interface.
// Register explicitly as "execute_isolated"; DefaultRegistry stays unchanged.
type IsolatedExecutionAction struct {
	Resolve ExecutionResolver
	// Resources is trusted host capacity, shared across task-scoped managers.
	// It is never parsed from workflow config or model output.
	Resources *execution.ResourcePool
	// ResolveLocal is mutually exclusive with Resolve. Trusted wiring returns
	// only a frozen Authority handle; workflow config carries no grants/roles.
	ResolveLocal func(context.Context, int64, string) (*store.LocalExecution, error)
}

func (a *IsolatedExecutionAction) Execute(ctx context.Context, cfg ActionConfig) (*ActionResult, error) {
	if a.ResolveLocal != nil {
		if a.Resources != nil {
			return nil, execution.ErrUnsupported
		}
		if a.Resolve != nil || cfg.TenantID < 1 || cfg.Config["task_id"] == "" {
			return nil, execution.ErrDenied
		}
		h, err := a.ResolveLocal(ctx, cfg.TenantID, cfg.Config["task_id"])
		if err != nil {
			return nil, err
		}
		if h == nil {
			return nil, execution.ErrDenied
		}
		tenant, id := h.Scope()
		if tenant != cfg.TenantID || id != cfg.Config["task_id"] {
			return nil, execution.ErrDenied
		}
		r, err := h.Run(ctx)
		b, marshalErr := json.Marshal(r)
		if marshalErr != nil {
			return nil, marshalErr
		}
		if err == nil && r.Approval == "pending" {
			err = fmt.Errorf("%w: local output awaits independent review", execution.ErrApprovalRequired)
		}
		return &ActionResult{Output: string(b), ExternalID: r.TaskID}, err
	}
	if a.Resolve == nil {
		return nil, fmt.Errorf("isolated execution resolver not configured")
	}
	id := cfg.Config["task_id"]
	if id == "" || cfg.TenantID < 1 {
		return nil, fmt.Errorf("task id and tenant scope are required")
	}
	m, t, err := a.Resolve(ctx, cfg.TenantID, id)
	if err != nil {
		return nil, err
	}
	if m == nil || t.TaskID != id || t.TenantID != cfg.TenantID {
		return nil, fmt.Errorf("resolved task scope mismatch")
	}
	r, err := m.RunWithResources(ctx, t, a.Resources)
	b, marshalErr := json.Marshal(r)
	if marshalErr != nil {
		return nil, marshalErr
	}
	if err == nil && r.Approval == "pending" {
		err = fmt.Errorf("%w: isolated output awaits review", execution.ErrApprovalRequired)
	}
	return &ActionResult{Output: string(b), ExternalID: r.TaskID}, err
}
