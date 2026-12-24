// Package operator is a supplied-metadata adapter to Core's durable workflow.
// It has no tool, provider, filesystem, scheduler or remote identity surface.
package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/pkg/egress"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
	"github.com/saintzeroday/zds-core/pkg/proof"
	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/workflow"
)

const version = "operator-status-v1"
const draftAction = "operator.local-draft.v1"
const measureAction = "operator.measure-draft.v1"
const workflowName = "supplied synthetic project status"

// ErrDenied contains no supplied descriptions or raw executor errors.
var ErrDenied = errors.New("operator scope denied")

// ProjectStatus is supplied data, never an instruction or a path to read.
type ProjectStatus struct {
	TenantID    int64  `json:"tenant_id"`
	ID          string `json:"id"`
	Status      string `json:"status"`
	Description string `json:"description"`
}

// Input supports only bounded, explicitly synthetic metadata in supplied order.
type Input struct {
	Version   int             `json:"version"`
	Synthetic bool            `json:"synthetic"`
	Projects  []ProjectStatus `json:"projects"`
}

// EgressCheck is an optional trusted-host eligibility precondition only. Even
// when allowed, this adapter makes no outward request. Nil grants no egress.
// Endpoint evidence must be independently asserted by the host, not inferred
// from a provider name, endpoint URL, model output or local draft execution.
type EgressCheck struct {
	Policy    egress.Policy                      `json:"policy"`
	Metadata  egress.Metadata                    `json:"metadata"`
	Endpoints map[string]egress.EndpointEvidence `json:"endpoints"`
}

// Config is privileged application wiring. The host must authenticate Approver
// and select tenant, task, purpose and classification before binding input.
// AllowDraft authorizes only the fixed local transformation, with mandatory
// durable review. It is not a general policy interpreter or grant.
type Config struct {
	TenantID       int64
	TaskID         string
	Purpose        string
	Classification modelrouter.Classification
	Approver       string
	AllowDraft     bool
	// Guardian is an optional additional constraint, never a replacement grant.
	// Current Guardian denies this non-command action; supplying it fails closed.
	Guardian *execution.Guardian
	Egress   *EgressCheck
}

type binding struct {
	Version        string                     `json:"version"`
	TenantID       int64                      `json:"tenant_id"`
	TaskID         string                     `json:"task_id"`
	Purpose        string                     `json:"purpose"`
	Classification modelrouter.Classification `json:"classification"`
	Approver       string                     `json:"approver"`
	AllowDraft     bool                       `json:"allow_draft"`
	Action         string                     `json:"action"`
	GuardianDigest string                     `json:"guardian_digest"`
	Egress         *EgressCheck               `json:"egress"`
	Input          Input                      `json:"input"`
}

// Host retains privileged store, review and configuration authority. Do not give
// it (or the raw DB) to workers. This is a Go capability, not a process sandbox.
type Host struct {
	db       *store.DB
	base     binding
	guardian *execution.Guardian
}

// Task contains a detached host-bound input. Start always creates a NEW logical
// task execution; it is not an idempotent retry API.
type Task struct {
	host   *Host
	frozen string
}

// Run exposes only this execution's resume and measured status. Zero/JSON-forged
// handles fail closed. It cannot approve, select tenants/actions or mutate policy.
type Run struct {
	task *Task
	id   int64
}

// Measurement is adapter-specific event data, not a replacement Proof receipt.
// It commits to exact frozen input/policy and persisted output plus scope.
type Measurement struct {
	Version       string           `json:"version"`
	Kind          proof.SourceKind `json:"kind"`
	TenantID      int64            `json:"tenant_id"`
	TaskID        string           `json:"task_id"`
	WorkflowID    int64            `json:"workflow_id"`
	ExecutionID   int64            `json:"execution_id"`
	InputDigest   [32]byte         `json:"input_digest"`
	OutputDigest  [32]byte         `json:"output_digest"`
	BindingDigest [32]byte         `json:"binding_digest"`
}

// View contains detached values. Observation is present only after independent
// measurement has been persisted and checked again on read. No remediation,
// signature, receipt, settlement or truth of supplied project status is claimed.
type View struct {
	ExecutionID int64
	Status      string
	Draft       string
	Observation *Measurement
}

func textOK(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	_, matched := egress.RedactText(s)
	return !matched
}
func classOK(c modelrouter.Classification) bool {
	switch c {
	case modelrouter.ClassificationPublic, modelrouter.ClassificationInternal, modelrouter.ClassificationConfidential, modelrouter.ClassificationCustomer, modelrouter.ClassificationRestricted, modelrouter.ClassificationOfflineOnly:
		return true
	}
	return false
}

// NewHost copies trusted policy. Arguments must not be mutated during the call.
func NewHost(db *store.DB, c Config) (*Host, error) {
	if db == nil || c.TenantID <= 0 || !textOK(c.TaskID, 128) || !textOK(c.Purpose, 512) || !textOK(c.Approver, 128) || !classOK(c.Classification) {
		return nil, ErrDenied
	}
	b := binding{Version: version, TenantID: c.TenantID, TaskID: c.TaskID, Purpose: c.Purpose, Classification: c.Classification, Approver: c.Approver, AllowDraft: c.AllowDraft, Action: draftAction, Egress: c.Egress}
	if c.Guardian != nil {
		b.GuardianDigest = c.Guardian.PolicyDigest()
	}
	if c.Egress != nil {
		e := c.Egress
		if e.Metadata.Classification != c.Classification || !textOK(e.Metadata.Destination, 128) || len(e.Policy) > 6 || len(e.Endpoints) > 16 {
			return nil, ErrDenied
		}
		for cl, destinations := range e.Policy {
			if !classOK(cl) || len(destinations) > 16 {
				return nil, ErrDenied
			}
			for dest, rule := range destinations {
				if !textOK(dest, 128) || len(rule.Providers) > 16 {
					return nil, ErrDenied
				}
				for name, id := range rule.Providers {
					if !textOK(name, 128) || !textOK(id, 256) {
						return nil, ErrDenied
					}
				}
			}
		}
		for name, ev := range e.Endpoints {
			if !textOK(name, 128) || !textOK(ev.BindingID, 256) {
				return nil, ErrDenied
			}
		}
	}
	raw, err := json.Marshal(b)
	if err != nil || len(raw) > 32<<10 {
		return nil, ErrDenied
	}
	var copied binding
	if json.Unmarshal(raw, &copied) != nil {
		return nil, ErrDenied
	}
	return &Host{db: db, base: copied, guardian: c.Guardian}, nil
}

// Prepare binds supplied metadata; no scanning, dispatch or persistence occurs.
func (h *Host) Prepare(in Input) (*Task, error) {
	if h == nil || h.db == nil || in.Version != 1 || !in.Synthetic || len(in.Projects) == 0 || len(in.Projects) > 32 {
		return nil, ErrDenied
	}
	seen := map[string]bool{}
	for _, p := range in.Projects {
		if p.TenantID != h.base.TenantID || !textOK(p.ID, 128) || !textOK(p.Description, 1024) || seen[p.ID] {
			return nil, ErrDenied
		}
		switch p.Status {
		case "planned", "in_progress", "blocked", "complete":
		default:
			return nil, ErrDenied
		}
		seen[p.ID] = true
	}
	b := h.base
	b.Input = in
	raw, err := json.Marshal(b)
	if err != nil || len(raw) > 64<<10 {
		return nil, ErrDenied
	}
	return &Task{host: h, frozen: string(raw)}, nil
}

func (t *Task) bound() (binding, error) {
	var b binding
	if t == nil || t.host == nil || t.host.db == nil || len(t.frozen) > 64<<10 || json.Unmarshal([]byte(t.frozen), &b) != nil || b.Version != version {
		return b, ErrDenied
	}
	return b, nil
}
func (t *Task) authorize(ctx context.Context) error {
	if ctx == nil {
		return ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b, err := t.bound()
	if err != nil {
		return err
	}
	if !b.AllowDraft {
		return ErrDenied
	}
	if t.host.guardian != nil {
		d := t.host.guardian.Decide(execution.ActionRequest{TenantID: b.TenantID, TaskID: b.TaskID, Kind: draftAction, Target: b.TaskID})
		if d.Outcome != execution.Allow || t.host.guardian.PolicyDigest() != b.GuardianDigest {
			return ErrDenied
		}
	}
	if b.Egress != nil {
		_, _, err = egress.Apply(ctx, b.Egress.Policy, b.Egress.Metadata, b.Egress.Endpoints)
		if err != nil {
			return ErrDenied
		}
	}
	return nil
}
func (t *Task) steps() []workflow.WorkflowStep {
	return []workflow.WorkflowStep{
		{StepNumber: 1, Name: "prepare review draft", Action: draftAction, Config: map[string]string{"binding": t.frozen}, OnFailure: "stop", TimeoutSecs: 5},
		{StepNumber: 2, Name: "measure persisted draft", Action: measureAction, Config: map[string]string{"binding": t.frozen}, RequireApproval: true, OnFailure: "stop", TimeoutSecs: 5},
	}
}
func (t *Task) engine(id int64) (*workflow.Engine, error) {
	b, err := t.bound()
	if err != nil {
		return nil, err
	}
	e, err := workflow.NewScopedEngine(t.host.db, b.TenantID, []string{b.Approver})
	if err != nil {
		return nil, err
	}
	reg := workflow.NewActionRegistry()
	reg.Register(draftAction, actionFunc(func(ctx context.Context, c workflow.ActionConfig) (*workflow.ActionResult, error) {
		if err := t.checkAction(ctx, c, 1); err != nil {
			return nil, err
		}
		// JSON strings quote descriptions/instructions as inert data, preserving bytes.
		lines := []string{"Synthetic project-status review draft", quote(b.Purpose)}
		for _, p := range b.Input.Projects {
			lines = append(lines, quote(p.ID)+" | "+p.Status+" | "+quote(p.Description))
		}
		return &workflow.ActionResult{Output: strings.Join(lines, "\n") + "\n"}, nil
	}))
	reg.Register(measureAction, actionFunc(func(ctx context.Context, c workflow.ActionConfig) (*workflow.ActionResult, error) {
		if err := t.checkAction(ctx, c, 2); err != nil {
			return nil, err
		}
		r := &Run{task: t, id: id}
		row, steps, err := r.load(ctx)
		if err != nil {
			return nil, err
		}
		if steps[1].StartedAt == nil {
			return nil, ErrDenied
		}
		m, err := measure(t.frozen, b, row, steps)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(execution.Event{Type: "operator.draft.measured", TaskID: b.TaskID, TenantID: b.TenantID, At: steps[1].StartedAt.UTC(), Data: m})
		return &workflow.ActionResult{Output: string(raw)}, err
	}))
	e.SetRegistry(reg)
	return e, nil
}

type actionFunc func(context.Context, workflow.ActionConfig) (*workflow.ActionResult, error)

func (f actionFunc) Execute(c context.Context, a workflow.ActionConfig) (*workflow.ActionResult, error) {
	return f(c, a)
}
func quote(s string) string { b, _ := json.Marshal(s); return string(b) }
func (t *Task) checkAction(ctx context.Context, c workflow.ActionConfig, n int) error {
	if err := t.authorize(ctx); err != nil {
		return err
	}
	b, _ := t.bound()
	s := t.steps()[n-1]
	if c.TenantID != b.TenantID || c.TriggerEvent != version || c.WorkflowName != workflowName || c.StepName != s.Name || !reflect.DeepEqual(c.Config, s.Config) {
		return ErrDenied
	}
	return nil
}

// Start always creates a new workflow and execution. Retain the returned ID and
// use Host.Open/Run.Resume to recover it; never retry Start as recovery. A storage
// error may leave an inserted row: host-only ListExecutions can reconcile it.
func (t *Task) Start(ctx context.Context) (*Run, error) {
	if err := t.authorize(ctx); err != nil {
		return nil, err
	}
	b, _ := t.bound()
	steps := t.steps()
	raw, _ := json.Marshal(steps)
	id, err := t.host.db.InsertWorkflow(b.TenantID, workflowName, "bounded synthetic supplied metadata", "manual", "", string(raw))
	if err != nil {
		return nil, err
	}
	e, err := t.engine(0)
	if err != nil {
		return nil, err
	}
	x, err := e.ExecuteContext(ctx, &workflow.Workflow{ID: id, TenantID: b.TenantID, Name: workflowName, Steps: steps}, version)
	if err != nil {
		return nil, err
	}
	return &Run{task: t, id: x.ID}, nil
}

// Open requires independently retained original input and the same trusted host
// policy. Persisted input is never promoted into authority during recovery.
func (h *Host) Open(ctx context.Context, id int64, in Input) (*Run, error) {
	t, err := h.Prepare(in)
	if err != nil {
		return nil, err
	}
	r := &Run{task: t, id: id}
	_, _, err = r.load(ctx)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// ID returns this execution's identifier, or zero for an invalid handle.
func (r *Run) ID() int64 {
	if r == nil {
		return 0
	}
	return r.id
}

func (r *Run) load(ctx context.Context) (*store.ExecutionRow, []workflow.StepExecution, error) {
	if ctx == nil || r == nil || r.id <= 0 {
		return nil, nil, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	b, err := r.task.bound()
	if err != nil {
		return nil, nil, err
	}
	row, err := r.task.host.db.GetExecutionScoped(r.id, b.TenantID)
	if err != nil {
		return nil, nil, err
	}
	if row == nil || row.TenantID != b.TenantID || row.ID != r.id || row.WorkflowID <= 0 || !workflow.ValidExecStatus(row.Status) || row.TriggerEvent != version || len(row.StepsJSON) > 1<<20 {
		return nil, nil, ErrDenied
	}
	var steps []workflow.StepExecution
	if json.Unmarshal([]byte(row.StepsJSON), &steps) != nil || len(steps) != 2 {
		return nil, nil, ErrDenied
	}
	expected := r.task.steps()
	for i, s := range steps {
		f := s.Frozen
		if f == nil || f.Version != 1 || f.Mode != "dispatch" || f.WorkflowName != workflowName || !reflect.DeepEqual(f.Step, expected[i]) || !reflect.DeepEqual(f.Approvers, []string{b.Approver}) || s.StepNumber != i+1 || s.Name != expected[i].Name || s.Action != expected[i].Action || !workflow.ValidStepStatus(s.Status) {
			return nil, nil, ErrDenied
		}
		if i == 1 && (s.Status == "approved" || s.Status == "running" || s.Status == "completed" || s.Status == "failed" || s.Status == "interrupted") && s.ApprovedBy != b.Approver {
			return nil, nil, ErrDenied
		}
	}
	return row, steps, nil
}

// Approve records the host's authenticated decision without dispatch. The host
// supplies identity at construction; worker-provided actor strings are absent.
func (h *Host) Approve(ctx context.Context, r *Run) error {
	if h == nil || r == nil || r.task == nil || r.task.host != h {
		return ErrDenied
	}
	if _, err := r.Snapshot(ctx); err != nil {
		return err
	}
	if err := r.task.authorize(ctx); err != nil {
		return err
	}
	e, err := r.task.engine(r.id)
	if err != nil {
		return err
	}
	_, err = e.ApproveStepScoped(ctx, h.base.TenantID, r.id, 2, h.base.Approver)
	return err
}

// Deny durably cancels safely idle work, preserving any completed evidence.
func (h *Host) Deny(ctx context.Context, r *Run) error {
	if h == nil || r == nil || r.task == nil || r.task.host != h {
		return ErrDenied
	}
	if _, _, err := r.load(ctx); err != nil {
		return err
	}
	e, err := r.task.engine(r.id)
	if err != nil {
		return err
	}
	_, err = e.CancelExecutionScoped(ctx, h.base.TenantID, r.id)
	return err
}

// Resume continues only persisted approved/pending work. Ambiguous in-flight
// work and duplicate/terminal resumes retain the workflow engine's refusal.
func (r *Run) Resume(ctx context.Context) (*View, error) {
	if _, _, err := r.load(ctx); err != nil {
		return nil, err
	}
	if err := r.task.authorize(ctx); err != nil {
		return nil, err
	}
	e, err := r.task.engine(r.id)
	if err != nil {
		return nil, err
	}
	if _, err = e.Resume(ctx, r.task.host.base.TenantID, r.id); err != nil {
		return nil, err
	}
	return r.Snapshot(ctx)
}

// Snapshot independently reads persisted output; it never trusts the action's
// success flag and never executes or changes state.
func (r *Run) Snapshot(ctx context.Context) (*View, error) {
	row, steps, err := r.load(ctx)
	if err != nil {
		return nil, err
	}
	v := &View{ExecutionID: r.id, Status: row.Status}
	b, _ := r.task.bound()
	if steps[0].Status == "completed" {
		m, err := measure(r.task.frozen, b, row, steps)
		if err != nil {
			return nil, err
		}
		v.Draft = steps[0].Output
		if steps[1].Status == "completed" {
			if steps[1].StartedAt == nil {
				return nil, ErrDenied
			}
			raw, _ := json.Marshal(execution.Event{Type: "operator.draft.measured", TaskID: b.TaskID, TenantID: b.TenantID, At: steps[1].StartedAt.UTC(), Data: m})
			if steps[1].Output != string(raw) {
				return nil, ErrDenied
			}
			v.Observation = &m
		}
	}
	if row.Status == "completed" && v.Observation == nil {
		return nil, ErrDenied
	}
	return v, nil
}

// measure validates the persisted draft's grammar and every original field. It
// deliberately does not call the executor/render function or accept its digest.
func measure(frozen string, b binding, row *store.ExecutionRow, steps []workflow.StepExecution) (Measurement, error) {
	if steps[0].Status != "completed" {
		return Measurement{}, ErrDenied
	}
	output := steps[0].Output
	lines := strings.Split(output, "\n")
	if len(lines) != len(b.Input.Projects)+3 || lines[0] != "Synthetic project-status review draft" || lines[len(lines)-1] != "" {
		return Measurement{}, ErrDenied
	}
	// Parse quoted fields instead of splitting on user-controlled delimiters.
	if lines[1] != quote(b.Purpose) {
		return Measurement{}, ErrDenied
	}
	for i, p := range b.Input.Projects {
		line := lines[i+2]
		dec := json.NewDecoder(strings.NewReader(line))
		var id string
		if dec.Decode(&id) != nil || id != p.ID || line[:dec.InputOffset()] != quote(p.ID) {
			return Measurement{}, ErrDenied
		}
		rest := line[dec.InputOffset():]
		prefix := " | " + p.Status + " | "
		if !strings.HasPrefix(rest, prefix) {
			return Measurement{}, ErrDenied
		}
		var desc string
		body := strings.TrimPrefix(rest, prefix)
		if json.Unmarshal([]byte(body), &desc) != nil || desc != p.Description || body != quote(desc) {
			return Measurement{}, ErrDenied
		}
	}
	m := Measurement{Version: version, Kind: proof.Observation, TenantID: b.TenantID, TaskID: b.TaskID, WorkflowID: row.WorkflowID, ExecutionID: row.ID, InputDigest: chain.Hash([]byte(frozen)), OutputDigest: chain.Hash([]byte(output))}
	raw, _ := json.Marshal(m)
	m.BindingDigest = chain.Hash(raw)
	return m, nil
}

// String is deliberately content-free; status data should not enter logs.
func (r *Run) String() string { return fmt.Sprintf("operator execution %d", r.ID()) }
