package operator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/workflow"
)

const DiagnosticClassification = "INTERNAL_PROTOTYPE_WITH_REAL_BOUNDED_EXECUTION"
const DiagnosticIntent = "verify-public-fixture-checksum"
const diagnosticVersion = "operator-local-diagnostic-v1"
const diagnosticSelect = "operator.select-checksum.v1"
const diagnosticExecute = "operator.execute-checksum.v1"
const diagnosticFixture = "ZDS Core public local diagnostic fixture v1\n"

// DiagnosticConfig is privileged local-host policy, retained independently of
// workflow storage. Identities are host assertions, not remote authentication.
// Only the fixed built-in public fixture is available; no path/command input.
type DiagnosticConfig struct {
	TenantID                             int64
	TaskID, Principal, Subject, Approver string
	NotBefore, ExpiresAt                 time.Time
	Allow, RequireApproval               bool
}

type diagnosticBinding struct {
	Version, Intent, Image string
	Config                 DiagnosticConfig
}

// DiagnosticHost owns persistence, Authority and signing. Give workers only a
// DiagnosticRun. The existing synthetic metadata Host remains unchanged.
type DiagnosticHost struct {
	db        *store.DB
	c         DiagnosticConfig
	frozen    string
	backend   *execution.LocalFixtureBackend
	anchor    chain.ProofExporter
	principal *store.SyntheticPrincipal
	reviewer  *store.SyntheticReviewer
	req       store.SyntheticRequest
}

type DiagnosticRun struct {
	host *DiagnosticHost
	id   int64
}

// DiagnosticEvidence is this fixed adapter's custody payload, not a new shared
// Evidence contract or remediation lifecycle. Result remains awaiting_review.
type DiagnosticEvidence struct {
	ExecutionID, WorkflowID                  int64
	Version, Classification, Binding, Method string
	Request                                  store.SyntheticRequest
	Result                                   execution.ExecutionResult
	Journal, Artifact                        []byte
	FixtureSHA256, ArtifactSHA256            [32]byte
}

type DiagnosticReceipt struct {
	Evidence DiagnosticEvidence   `json:"evidence"`
	Proof    *chain.PortableProof `json:"proof"`
}

type DiagnosticView struct {
	ExecutionID    int64              `json:"execution_id"`
	Status         string             `json:"status"`
	Classification string             `json:"classification"`
	Receipt        *DiagnosticReceipt `json:"receipt,omitempty"`
}

// NewDiagnosticHost binds the existing fixed local backend and Authority. It
// performs no DB writes, grants or dispatch. Signing must be explicitly enabled.
func NewDiagnosticHost(db *store.DB, c DiagnosticConfig, backend *execution.LocalFixtureBackend, anchor chain.ProofExporter) (*DiagnosticHost, error) {
	if db == nil || backend == nil || anchor == nil || !anchor.Enabled() || !textOK(c.TaskID, 128) || c.Principal == c.Approver || c.NotBefore.IsZero() || !c.ExpiresAt.After(c.NotBefore) || c.ExpiresAt.Sub(c.NotBefore) > 24*time.Hour {
		return nil, ErrDenied
	}
	c.NotBefore, c.ExpiresAt = c.NotBefore.UTC(), c.ExpiresAt.UTC()
	command := execution.Command{Argv: []string{"sha256sum", "fixture.txt"}}
	validation := []execution.Validation{{Name: "fixture-readback", Command: command}}
	limits := execution.DefaultLimits()
	limits.TimeoutSeconds, limits.OutputBytes, limits.ArtifactBytes = 5, 256, 128
	task := execution.TaskSpec{TaskID: c.TaskID, TenantID: c.TenantID, WorkerID: c.Subject, WorkerRole: "public-diagnostic", Backend: backend.Name(), Image: backend.Image(), Capabilities: execution.CapabilityPolicy{Shell: true, Network: execution.NetworkPolicy{Mode: "offline"}}, Limits: limits, Command: command, Validation: validation, Inputs: map[string][]byte{"fixture.txt": []byte(diagnosticFixture)}, ExpectedArtifacts: []string{"sha256.txt"}}
	action := execution.ActionRequest{TenantID: c.TenantID, TaskID: c.TaskID, Kind: "execute", Target: "fixture.txt", Command: command}
	policy := execution.Policy{Version: diagnosticVersion, TenantID: c.TenantID, TaskID: c.TaskID, Backend: backend.Name(), Images: []string{backend.Image()}, Max: limits, Shell: true, Validation: validation}
	id := fmt.Sprintf("operator-%x", sha256.Sum256([]byte(c.TaskID)))
	p, reviewer, _, err := db.NewSyntheticAuthority(store.SyntheticFixture{TenantID: c.TenantID, Principal: c.Principal, Subject: c.Subject, Reviewer: c.Approver, BudgetID: id, LimitUnits: 1, MaxReservationUnits: 1, NotBefore: c.NotBefore, ExpiresAt: c.ExpiresAt, Policy: policy, Action: action})
	if err != nil {
		return nil, ErrDenied
	}
	raw, err := json.Marshal(diagnosticBinding{diagnosticVersion, DiagnosticIntent, backend.Image(), c})
	if err != nil {
		return nil, ErrDenied
	}
	approvalID := ""
	if c.RequireApproval {
		approvalID = id
	}
	return &DiagnosticHost{db: db, c: c, frozen: string(raw), backend: backend, anchor: anchor, principal: p, reviewer: reviewer, req: store.SyntheticRequest{Key: id, GrantID: id, GrantVersion: 1, ApprovalID: approvalID, MaxUnits: 1, Task: task, Action: action}}, nil
}

func (h *DiagnosticHost) steps() []workflow.WorkflowStep {
	return []workflow.WorkflowStep{
		{StepNumber: 1, Name: "select fixed public checksum tool", Action: diagnosticSelect, Config: map[string]string{"binding": h.frozen}, TimeoutSecs: 10, OnFailure: "stop"},
		{StepNumber: 2, Name: "execute verify and record custody", Action: diagnosticExecute, Config: map[string]string{"binding": h.frozen}, RequireApproval: h.c.RequireApproval, TimeoutSecs: 15, OnFailure: "stop"},
	}
}

func diagnosticAllowed(r store.SyntheticResult, err error) error {
	if err != nil {
		return err
	}
	if r.Outcome != execution.Allow {
		return ErrDenied
	}
	return nil
}

func (h *DiagnosticHost) engine() (*workflow.Engine, error) {
	e, err := workflow.NewScopedEngine(h.db, h.c.TenantID, []string{h.c.Approver})
	if err != nil {
		return nil, err
	}
	reg := workflow.NewActionRegistry()
	for i, name := range []string{diagnosticSelect, diagnosticExecute} {
		reg.Register(name, actionFunc(func(ctx context.Context, cfg workflow.ActionConfig) (*workflow.ActionResult, error) {
			step := h.steps()[i]
			if cfg.TenantID != h.c.TenantID || cfg.WorkflowName != diagnosticVersion || cfg.TriggerEvent != DiagnosticIntent || cfg.StepName != step.Name || !reflect.DeepEqual(cfg.Config, step.Config) {
				return nil, ErrDenied
			}
			if i == 0 {
				if !h.c.Allow {
					return nil, ErrDenied
				}
				if err := diagnosticAllowed(h.principal.CreateBudget(ctx)); err != nil {
					return nil, err
				}
				g := store.SyntheticGrant{ID: h.req.GrantID, Version: 1, TenantID: h.c.TenantID, Issuer: h.c.Principal, Subject: h.c.Subject, BudgetID: h.req.Key, MaxUnits: 1, NotBefore: h.c.NotBefore, ExpiresAt: h.c.ExpiresAt, RequireApproval: h.c.RequireApproval}
				if err := diagnosticAllowed(h.principal.Issue(ctx, g, h.req.Task, h.req.Action)); err != nil {
					return nil, err
				}
				outcome := execution.Allow
				if h.c.RequireApproval {
					rec := &diagnosticJournal{}
					local, err := h.principal.NewLocalExecution(h.req, h.backend, rec)
					if err != nil {
						return nil, err
					}
					result, err := local.Run(ctx)
					if !errors.Is(err, execution.ErrApprovalRequired) || result.Status != "awaiting_approval" || len(rec.snapshot()) != 0 {
						return nil, ErrDenied
					}
					outcome = execution.RequireHuman
				}
				return &workflow.ActionResult{Output: string(outcome)}, nil
			}
			p, err := h.execute(ctx, cfg.ExecutionID, cfg.WorkflowID)
			if err != nil {
				return nil, err
			}
			raw, err := json.Marshal(p)
			return &workflow.ActionResult{Output: string(raw)}, err
		}))
	}
	e.SetRegistry(reg)
	return e, nil
}

// Start creates a new durable workflow; retain ID and use Open after a restart.
// A repeated TaskID cannot execute twice: the Authority claim is one-shot.
func (h *DiagnosticHost) Start(ctx context.Context, intent string) (*DiagnosticRun, error) {
	if h == nil || ctx == nil || intent != DiagnosticIntent {
		return nil, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	steps := h.steps()
	raw, _ := json.Marshal(steps)
	id, err := h.db.InsertWorkflow(h.c.TenantID, diagnosticVersion, "one public local checksum diagnostic", "manual", "", string(raw))
	if err != nil {
		return nil, err
	}
	e, err := h.engine()
	if err != nil {
		return nil, err
	}
	x, err := e.ExecuteContext(ctx, &workflow.Workflow{ID: id, TenantID: h.c.TenantID, Name: diagnosticVersion, Steps: steps}, DiagnosticIntent)
	if err != nil {
		return nil, err
	}
	return &DiagnosticRun{h, x.ID}, nil
}

// Open requires independently retained host policy, not policy read from a row.
func (h *DiagnosticHost) Open(ctx context.Context, id int64) (*DiagnosticRun, error) {
	r := &DiagnosticRun{h, id}
	_, _, err := r.load(ctx)
	if err != nil {
		return nil, err
	}
	return r, nil
}
func (r *DiagnosticRun) ID() int64 {
	if r == nil {
		return 0
	}
	return r.id
}
func (r *DiagnosticRun) load(ctx context.Context) (*store.ExecutionRow, []workflow.StepExecution, error) {
	if ctx == nil || r == nil || r.host == nil || r.id <= 0 {
		return nil, nil, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	h := r.host
	row, err := h.db.GetExecutionScoped(r.id, h.c.TenantID)
	if err != nil {
		return nil, nil, err
	}
	if row == nil || row.TriggerEvent != DiagnosticIntent || !workflow.ValidExecStatus(row.Status) || len(row.StepsJSON) > 2<<20 {
		return nil, nil, ErrDenied
	}
	var steps []workflow.StepExecution
	if json.Unmarshal([]byte(row.StepsJSON), &steps) != nil || len(steps) != 2 {
		return nil, nil, ErrDenied
	}
	for i, s := range steps {
		f := s.Frozen
		want := h.steps()[i]
		if f == nil || f.Version != 1 || f.Mode != "dispatch" || f.WorkflowName != diagnosticVersion || !reflect.DeepEqual(f.Step, want) || !reflect.DeepEqual(f.Approvers, []string{h.c.Approver}) || s.StepNumber != i+1 || s.Name != want.Name || s.Action != want.Action || !workflow.ValidStepStatus(s.Status) {
			return nil, nil, ErrDenied
		}
		if i == 1 && h.c.RequireApproval && (s.Status == "approved" || s.Status == "running" || s.Status == "completed" || s.Status == "failed" || s.Status == "interrupted") && s.ApprovedBy != h.c.Approver {
			return nil, nil, ErrDenied
		}
	}
	return row, steps, nil
}

// Approve is a host-only decision. actor must come from a trusted local caller;
// the CLI labels it as an assertion, not an authenticated independent identity.
func (h *DiagnosticHost) Approve(ctx context.Context, r *DiagnosticRun, actor string, expires time.Time) error {
	if h == nil || r == nil || r.host != h || actor != h.c.Approver {
		return ErrDenied
	}
	row, steps, err := r.load(ctx)
	if err != nil {
		return err
	}
	if !h.c.Allow || row.Status != "paused" || steps[0].Status != "completed" || steps[1].Status != "awaiting_approval" {
		return ErrDenied
	}
	if err := diagnosticAllowed(h.reviewer.Approve(ctx, h.req, expires)); err != nil {
		return err
	}
	e, err := h.engine()
	if err != nil {
		return err
	}
	_, err = e.ApproveStepScoped(ctx, h.c.TenantID, r.id, 2, actor)
	return err
}

func (h *DiagnosticHost) Deny(ctx context.Context, r *DiagnosticRun) error {
	if h == nil || r == nil || r.host != h {
		return ErrDenied
	}
	if _, _, err := r.load(ctx); err != nil {
		return err
	}
	e, err := h.engine()
	if err != nil {
		return err
	}
	_, err = e.CancelExecutionScoped(ctx, h.c.TenantID, r.id)
	if err != nil {
		return err
	}
	local, err := h.principal.NewLocalExecution(h.req, h.backend, &diagnosticJournal{})
	if err != nil {
		return err
	}
	return local.Cancel(ctx)
}

func (r *DiagnosticRun) Resume(ctx context.Context) (*DiagnosticView, error) {
	if _, _, err := r.load(ctx); err != nil {
		return nil, err
	}
	e, err := r.host.engine()
	if err != nil {
		return nil, err
	}
	if _, err = e.Resume(ctx, r.host.c.TenantID, r.id); err != nil {
		return nil, err
	}
	return r.Snapshot(ctx)
}

func (r *DiagnosticRun) Snapshot(ctx context.Context) (*DiagnosticView, error) {
	row, steps, err := r.load(ctx)
	if err != nil {
		return nil, err
	}
	v := &DiagnosticView{ExecutionID: r.id, Status: row.Status, Classification: DiagnosticClassification}
	if steps[1].Status == "completed" {
		var p DiagnosticReceipt
		if json.Unmarshal([]byte(steps[1].Output), &p) != nil || p.Evidence.Binding != r.host.frozen || p.Evidence.ExecutionID != row.ID || p.Evidence.WorkflowID != row.WorkflowID || steps[0].Status != "completed" {
			return nil, ErrDenied
		}
		pin, err := r.host.anchor.ExportProof(diagnosticRecordID(r.host.c.TenantID, r.host.c.TaskID))
		if err != nil {
			return nil, ErrDenied
		}
		if err = VerifyDiagnosticReceipt([]byte(steps[1].Output), r.host.c.TenantID, r.host.c.TaskID, pin.Block.SignerPubKey[:]); err != nil {
			return nil, err
		}
		v.Receipt = &p
	}
	if row.Status == "completed" && v.Receipt == nil {
		return nil, ErrDenied
	}
	return v, nil
}

// The journal is bounded, host-owned and serialized. snapshot is used only
// after synchronous Run returns, including its terminal event and cleanup.
type diagnosticJournal struct {
	mu   sync.Mutex
	data []byte
}

func (j *diagnosticJournal) Record(e execution.Event) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(j.data)+len(b)+1 > 1<<20 {
		return ErrDenied
	}
	j.data = append(j.data, append(b, '\n')...)
	return nil
}
func (j *diagnosticJournal) snapshot() []byte {
	j.mu.Lock()
	defer j.mu.Unlock()
	return bytes.Clone(j.data)
}

func diagnosticRecordID(tenant int64, task string) string {
	return fmt.Sprintf("operator:%d:%x", tenant, sha256.Sum256([]byte(task)))
}
func (h *DiagnosticHost) execute(ctx context.Context, executionID, workflowID int64) (*DiagnosticReceipt, error) {
	if !h.c.Allow || executionID <= 0 || workflowID <= 0 {
		return nil, ErrDenied
	}
	j := &diagnosticJournal{}
	local, err := h.principal.NewLocalExecution(h.req, h.backend, j)
	if err != nil {
		return nil, err
	}
	r, err := local.Run(ctx)
	if err != nil {
		return nil, err
	}
	if len(r.Artifacts) != 1 {
		return nil, ErrDenied
	}
	artifact := bytes.Clone(r.Artifacts[0].Data)
	journal := j.snapshot()
	sum := sha256.Sum256([]byte(diagnosticFixture))
	r, err = local.VerifyDiagnostic(ctx, sum, artifact, journal)
	if err != nil {
		return nil, err
	}
	e := DiagnosticEvidence{executionID, workflowID, diagnosticVersion, DiagnosticClassification, h.frozen, "go-crypto-sha256-and-execution-journal-v1", h.req, r, journal, artifact, sum, sha256.Sum256(artifact)}
	raw, _ := json.Marshal(e)
	id := diagnosticRecordID(h.c.TenantID, h.c.TaskID)
	if _, found, err := h.anchor.LookupHash(id); err != nil || found {
		return nil, ErrDenied
	}
	if err = h.anchor.Append(id, chain.RecordCustody, sha256.Sum256(raw), strconv.FormatInt(h.c.TenantID, 10), time.Now().Unix()); err != nil {
		return nil, err
	}
	p, err := h.anchor.ExportProof(id)
	if err != nil {
		return nil, err
	}
	return &DiagnosticReceipt{e, p}, nil
}

// VerifyDiagnosticReceipt needs independently retained tenant/task/key pins and
// no DB, ledger, backend, grants or network. It verifies custody and recomputes
// the built-in fixture's expected output. It does not authenticate host identity.
func VerifyDiagnosticReceipt(raw []byte, tenant int64, task string, key ed25519.PublicKey) error {
	if len(raw) == 0 || len(raw) > 2<<20 || tenant <= 0 || !textOK(task, 128) {
		return ErrDenied
	}
	var p DiagnosticReceipt
	if json.Unmarshal(raw, &p) != nil {
		return ErrDenied
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ErrDenied
	}
	e := p.Evidence
	if e.ExecutionID <= 0 || e.WorkflowID <= 0 {
		return ErrDenied
	}
	var binding diagnosticBinding
	if json.Unmarshal([]byte(e.Binding), &binding) != nil || binding.Version != diagnosticVersion || binding.Intent != DiagnosticIntent || binding.Config.TenantID != tenant || binding.Config.TaskID != task || !binding.Config.Allow || e.Version != diagnosticVersion || e.Classification != DiagnosticClassification || e.Method != "go-crypto-sha256-and-execution-journal-v1" {
		return ErrDenied
	}
	sum := sha256.Sum256([]byte(diagnosticFixture))
	want := hex.EncodeToString(sum[:]) + "  fixture.txt\n"
	r := e.Result
	if e.FixtureSHA256 != sum || e.ArtifactSHA256 != sha256.Sum256([]byte(want)) || r.TaskID != task || r.TenantID != tenant || r.Status != "awaiting_review" || r.Evaluation != "checks_passed_review_required" || r.Approval != "pending" || r.Error != "" || r.CleanupError != "" || r.Environment.Image != binding.Image || r.Environment.Backend != execution.LocalFixtureBackendName || len(r.Commands) != 1 || len(r.Validation) != 1 || len(r.Artifacts) != 1 || len(e.Journal) == 0 {
		return ErrDenied
	}
	for _, c := range []execution.CommandResult{r.Commands[0], r.Validation[0].CommandResult} {
		if c.ExitCode != 0 || c.Truncated || c.Stderr != "" || c.Stdout != want {
			return ErrDenied
		}
	}
	if !r.Validation[0].Passed || r.Validation[0].Name != "fixture-readback" || !bytes.Equal(e.Artifact, []byte(want)) || r.Artifacts[0].SHA256 != fmt.Sprintf("%x", e.ArtifactSHA256) || r.Artifacts[0].Size != len(want) || r.Artifacts[0].Name != "sha256.txt" || e.Request.Task.TenantID != tenant || e.Request.Task.TaskID != task || execution.ValidateLocalFixtureTask(e.Request.Task) != nil || !bytes.Equal(e.Request.Task.Inputs["fixture.txt"], []byte(diagnosticFixture)) {
		return ErrDenied
	}
	b, _ := json.Marshal(e)
	return chain.VerifyPortableProof(p.Proof, key, diagnosticRecordID(tenant, task), strconv.FormatInt(tenant, 10), chain.RecordCustody, sha256.Sum256(b))
}
