package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/saintzeroday/zds-core/store"
)

// DurableStore extends the legacy Store without changing existing consumers.
// Implementations must provide atomic conditional transitions and terminal run
// counting, as store.DB does. These are trusted host persistence operations.
type DurableStore interface {
	Store
	GetExecutionScoped(id, tenantID int64) (*store.ExecutionRow, error)
	CompareAndSwapExecution(before, after store.ExecutionRow) error
}

// FrozenStep is persisted inside the existing execution steps JSON. Configuration,
// approval policy, failure policy, timeout, workflow name and dispatch mode never
// come from the current template during resume. Host-selected registry executors
// themselves remain trusted wiring, not serialized code or identity proof.
type FrozenStep struct {
	Version      int          `json:"version"`
	Step         WorkflowStep `json:"step"`
	WorkflowName string       `json:"workflow_name"`
	Approvers    []string     `json:"approvers"`
	Mode         string       `json:"mode"` // simulation or dispatch
}

var errDispatchConfiguration = errors.New("configured dispatch unavailable")

type hostScope struct {
	tenant    int64
	approvers []string
}

// NewScopedEngine binds trusted-host tenant and approval policy. The host must
// authenticate actors before invoking approval and must not derive this policy
// from model output. This is not remote authentication or an arbitrary-code
// sandbox. Empty approvers deny all approvals. Input policy is copied.
func NewScopedEngine(s DurableStore, tenantID int64, approvers []string) (*Engine, error) {
	if s == nil || tenantID <= 0 {
		return nil, fmt.Errorf("durable store and tenant required")
	}
	for _, a := range approvers {
		if !validActor(a) {
			return nil, fmt.Errorf("invalid host approver")
		}
	}
	return &Engine{store: s, scope: &hostScope{tenant: tenantID, approvers: append([]string(nil), approvers...)}}, nil
}

func validActor(a string) bool { return a != "" && a == strings.TrimSpace(a) && utf8.ValidString(a) }
func containsActor(actors []string, actor string) bool {
	for _, a := range actors {
		if a == actor {
			return true
		}
	}
	return false
}
func (e *Engine) scoped(tenant int64) (DurableStore, error) {
	if e == nil || e.scope == nil || tenant <= 0 || tenant != e.scope.tenant {
		return nil, fmt.Errorf("trusted tenant scope required")
	}
	s, ok := e.store.(DurableStore)
	if !ok || s == nil {
		return nil, fmt.Errorf("durable store required")
	}
	return s, nil
}

// ExecuteContext starts a NEW execution on every call (not an idempotent start).
// Resume an existing execution by its ID; do not re-call Execute to retry it.
func (e *Engine) ExecuteContext(ctx context.Context, wf *Workflow, event string) (*Execution, error) {
	if e == nil || e.store == nil || wf == nil || ctx == nil {
		return nil, fmt.Errorf("engine, store, context and workflow required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if wf.ID <= 0 || wf.TenantID <= 0 || (e.scope != nil && e.scope.tenant != wf.TenantID) {
		return nil, fmt.Errorf("invalid workflow tenant scope")
	}
	x := &Execution{WorkflowID: wf.ID, TenantID: wf.TenantID, Status: "running", TriggerEvent: event, StartedAt: time.Now()}
	mode := "simulation"
	if e.registry != nil {
		mode = "dispatch"
	}
	if !utf8.ValidString(wf.Name) || !utf8.ValidString(event) {
		return nil, fmt.Errorf("invalid workflow text")
	}
	seen := map[int]bool{}
	for _, step := range wf.Steps {
		if step.StepNumber <= 0 || seen[step.StepNumber] || step.TimeoutSecs < 0 || step.TimeoutSecs > 86400 ||
			(step.OnFailure != "" && step.OnFailure != "stop" && step.OnFailure != "continue" && step.OnFailure != "skip") {
			return nil, fmt.Errorf("invalid step number, timeout or failure policy")
		}
		seen[step.StepNumber] = true
		// JSON uses replacement characters for invalid UTF-8. Reject it rather than
		// changing exact configuration/approval bytes during the durable round trip.
		if !validStepText(step) {
			return nil, fmt.Errorf("invalid workflow text")
		}
		step.Config = copyConfig(step.Config)
		f := &FrozenStep{Version: 1, Step: step, WorkflowName: wf.Name, Mode: mode}
		if e.scope != nil {
			f.Approvers = append([]string(nil), e.scope.approvers...)
		}
		x.Steps = append(x.Steps, StepExecution{StepNumber: step.StepNumber, Name: step.Name, Action: step.Action, Status: "pending", Frozen: f})
	}
	row, err := executionRow(x)
	if err != nil {
		return nil, err
	}
	id, err := e.store.InsertExecution(x.WorkflowID, x.TenantID, x.Status, event, row.StepsJSON)
	if err != nil {
		return nil, fmt.Errorf("insert execution: %w", err)
	}
	x.ID = id
	row.ID = id
	return e.run(ctx, x, e.saver(row))
}

func validStepText(s WorkflowStep) bool {
	if !utf8.ValidString(s.Name) || !utf8.ValidString(s.Action) {
		return false
	}
	for k, v := range s.Config {
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			return false
		}
	}
	return true
}
func copyConfig(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
func executionRow(x *Execution) (store.ExecutionRow, error) {
	b, err := json.Marshal(x.Steps)
	if err != nil {
		return store.ExecutionRow{}, err
	}
	return store.ExecutionRow{ID: x.ID, WorkflowID: x.WorkflowID, TenantID: x.TenantID, Status: x.Status,
		TriggerEvent: x.TriggerEvent, StepsJSON: string(b), Error: x.Error, StartedAt: x.StartedAt, CompletedAt: x.CompletedAt}, nil
}
func (e *Engine) saver(before store.ExecutionRow) func(*Execution) error {
	return func(x *Execution) error {
		after, err := executionRow(x)
		if err != nil {
			return err
		}
		if s, ok := e.store.(DurableStore); ok {
			err = s.CompareAndSwapExecution(before, after)
		} else {
			// Compatibility only: old stores cannot atomically commit run count/state.
			// Every failure is still returned and stops this invocation before next action.
			err = e.store.UpdateExecution(x.ID, x.Status, after.StepsJSON, x.Error, x.CompletedAt)
			if err == nil && x.CompletedAt != nil {
				err = e.store.IncrementWorkflowRunCount(x.WorkflowID)
			}
		}
		if err != nil {
			return fmt.Errorf("persist execution: %w", err)
		}
		before = after
		return nil
	}
}

func (e *Engine) load(tenant, id int64) (*Execution, store.ExecutionRow, error) {
	s, err := e.scoped(tenant)
	if err != nil {
		return nil, store.ExecutionRow{}, err
	}
	r, err := s.GetExecutionScoped(id, tenant)
	if err != nil {
		return nil, store.ExecutionRow{}, err
	}
	if r == nil || r.ID != id || r.TenantID != tenant {
		return nil, store.ExecutionRow{}, store.ErrWorkflowConflict
	}
	x := &Execution{ID: r.ID, WorkflowID: r.WorkflowID, TenantID: r.TenantID, Status: r.Status, TriggerEvent: r.TriggerEvent, StartedAt: r.StartedAt, CompletedAt: r.CompletedAt, Error: r.Error}
	if err = json.Unmarshal([]byte(r.StepsJSON), &x.Steps); err != nil {
		return nil, *r, fmt.Errorf("invalid persisted steps: %w", err)
	}
	if err = validateFrozen(x); err != nil {
		return nil, *r, err
	}
	return x, *r, nil
}

func validateFrozen(x *Execution) error {
	if len(x.Steps) == 0 {
		return fmt.Errorf("empty legacy or interrupted execution requires manual reconciliation")
	}
	seen := map[int]bool{}
	for _, s := range x.Steps {
		f := s.Frozen
		if f == nil || f.Version != 1 || f.Step.StepNumber != s.StepNumber || f.Step.Name != s.Name || f.Step.Action != s.Action ||
			s.StepNumber <= 0 || seen[s.StepNumber] || !ValidStepStatus(s.Status) ||
			(f.Mode != "simulation" && f.Mode != "dispatch") || f.Step.TimeoutSecs < 0 || f.Step.TimeoutSecs > 86400 ||
			(f.Step.OnFailure != "" && f.Step.OnFailure != "stop" && f.Step.OnFailure != "continue" && f.Step.OnFailure != "skip") {
			return fmt.Errorf("legacy or invalid frozen execution requires manual reconciliation")
		}
		seen[s.StepNumber] = true
		if s.Status == "approved" || (f.Step.RequireApproval && (s.Status == "running" || s.Status == "completed" || s.Status == "failed" || s.Status == "interrupted")) {
			if !validActor(s.ApprovedBy) || !containsActor(f.Approvers, s.ApprovedBy) {
				return fmt.Errorf("invalid persisted approval")
			}
		}
	}
	return nil
}

// ApproveStepScoped persists approval of the exact currently awaiting step. It
// does not dispatch; call Resume explicitly. Replays/conflicts return errors.
// actor must be supplied by the trusted host's authenticated identity boundary.
func (e *Engine) ApproveStepScoped(ctx context.Context, tenantID, executionID int64, expectedStep int, actor string) (*Execution, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	x, row, err := e.load(tenantID, executionID)
	if err != nil {
		return nil, err
	}
	if !validActor(actor) || !containsActor(e.scope.approvers, actor) || x.Status != "paused" || x.CompletedAt != nil {
		return nil, store.ErrWorkflowConflict
	}
	for i := range x.Steps {
		s := &x.Steps[i]
		if s.Status == "completed" || s.Status == "skipped" || (s.Status == "failed" && s.Frozen.Step.OnFailure == "continue") {
			continue
		}
		if s.StepNumber != expectedStep || s.Status != "awaiting_approval" || !s.Frozen.Step.RequireApproval || !containsActor(s.Frozen.Approvers, actor) {
			return nil, store.ErrWorkflowConflict
		}
		s.Status = "approved"
		s.ApprovedBy = actor
		x.Status = "running"
		if err = e.saver(row)(x); err != nil {
			return nil, err
		}
		return x, nil
	}
	return nil, store.ErrWorkflowConflict
}

// Resume uses only frozen pending/approved work. An in-flight/interrupted step is
// an unknown external outcome and is never retried automatically. Terminal runs
// and duplicate resume attempts fail closed rather than claiming new execution.
func (e *Engine) Resume(ctx context.Context, tenantID, executionID int64) (*Execution, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	x, row, err := e.load(tenantID, executionID)
	if err != nil {
		return nil, err
	}
	if x.Status != "running" || x.CompletedAt != nil {
		return nil, store.ErrWorkflowConflict
	}
	for _, s := range x.Steps {
		if s.Status == "running" || s.Status == "interrupted" {
			return nil, fmt.Errorf("action outcome unknown; manual reconciliation required")
		}
	}
	return e.run(ctx, x, e.saver(row))
}

// CancelExecutionScoped preserves all step history. An in-flight action cannot
// be cancelled by another engine: cancellation is not proof the effect stopped.
func (e *Engine) CancelExecutionScoped(ctx context.Context, tenantID, executionID int64) (*Execution, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	x, row, err := e.load(tenantID, executionID)
	if err != nil {
		return nil, err
	}
	if (x.Status != "running" && x.Status != "paused") || x.CompletedAt != nil {
		return nil, store.ErrWorkflowConflict
	}
	for _, s := range x.Steps {
		if s.Status == "running" || s.Status == "interrupted" {
			return nil, fmt.Errorf("action outcome unknown; cancellation refused")
		}
	}
	return finish(x, "cancelled", "cancelled by host", e.saver(row))
}

func finish(x *Execution, status, message string, save func(*Execution) error) (*Execution, error) {
	now := time.Now()
	x.Status = status
	x.Error = message
	x.CompletedAt = &now
	if err := save(x); err != nil {
		return nil, err
	}
	return x, nil
}

func (e *Engine) run(ctx context.Context, x *Execution, save func(*Execution) error) (*Execution, error) {
	for i := range x.Steps {
		s := &x.Steps[i]
		f := s.Frozen
		switch s.Status {
		case "completed", "skipped":
			continue
		case "failed":
			if f.Step.OnFailure == "continue" {
				continue
			}
			return nil, fmt.Errorf("failed step requires manual reconciliation")
		case "pending", "approved":
		default:
			return nil, fmt.Errorf("step is not safely resumable")
		}
		if err := ctx.Err(); err != nil {
			return finish(x, "cancelled", err.Error(), save)
		}
		if f.Step.RequireApproval && s.Status != "approved" {
			s.Status = "awaiting_approval"
			x.Status = "paused"
			if err := save(x); err != nil {
				return nil, err
			}
			return x, nil
		}
		// Persist the claim BEFORE calling any executor. Only this CAS winner owns
		// the in-flight action. Crashes on either side of dispatch remain ambiguous.
		now := time.Now()
		s.Status = "running"
		s.StartedAt = &now
		if err := save(x); err != nil {
			return nil, err
		}
		output, err := e.dispatch(ctx, f, x.TriggerEvent, x.TenantID, x.ID, x.WorkflowID)
		done := time.Now()
		s.CompletedAt = &done
		if err != nil {
			s.Status = "failed"
			s.Error = err.Error()
			if errors.Is(err, errDispatchConfiguration) {
				return finish(x, "failed", err.Error(), save)
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				s.Status = "interrupted"
				return finish(x, "failed", "action outcome unknown after interruption", save)
			}
			switch f.Step.OnFailure {
			case "continue":
				if err := save(x); err != nil {
					return nil, err
				}
				continue
			case "skip":
				for j := i + 1; j < len(x.Steps); j++ {
					x.Steps[j].Status = "skipped"
				}
				return finish(x, "completed", "", save)
			default:
				return finish(x, "failed", err.Error(), save)
			}
		}
		s.Status = "completed"
		s.Output = output
		if err := save(x); err != nil {
			return nil, err
		}
	}
	return finish(x, "completed", "", save)
}

func (e *Engine) dispatch(ctx context.Context, f *FrozenStep, event string, tenant, executionID, workflowID int64) (string, error) {
	if f.Mode == "simulation" {
		return simulateAction(f.Step)
	}
	if e.registry == nil {
		return "", fmt.Errorf("%w: registry missing", errDispatchConfiguration)
	}
	executor := e.registry.Get(f.Step.Action)
	if executor == nil {
		return "", fmt.Errorf("%w: executor missing for %s", errDispatchConfiguration, f.Step.Action)
	}
	seconds := f.Step.TimeoutSecs
	if seconds == 0 {
		seconds = 30
	}
	stepCtx, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
	defer cancel()
	if err := stepCtx.Err(); err != nil {
		return "", err
	}
	result, err := executor.Execute(stepCtx, ActionConfig{ExecutionID: executionID, WorkflowID: workflowID, Config: copyConfig(f.Step.Config), TriggerEvent: event, TenantID: tenant, WorkflowName: f.WorkflowName, StepName: f.Step.Name})
	// A late 'success' is not evidence of a safe known outcome. Never advance after
	// interruption, even if the frozen failure policy normally allows continue.
	if ctxErr := stepCtx.Err(); ctxErr != nil {
		return "", ctxErr
	}
	if err != nil {
		return "", err
	}
	if result == nil {
		return "", fmt.Errorf("executor returned no result")
	}
	return result.Output, nil
}
