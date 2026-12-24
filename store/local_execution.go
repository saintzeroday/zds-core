package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/proof"
	"github.com/google/uuid"
)

// LocalExecution is a host-created, exact-request capability. Give only this
// handle to a workflow, retaining principal/reviewer/DB/backend on the host.
// Legacy synthetic Allow results remain historical and cannot dispatch tools.
type LocalExecution struct {
	mu        sync.Mutex
	proofMu   sync.Mutex // serializes receipt creation; never grants dispatch authority
	authority *syntheticAuthority
	request   SyntheticRequest
	backend   execution.Backend
	recorder  execution.Recorder
	cancel    context.CancelFunc
	result    *execution.ExecutionResult
	decision  SyntheticResult
}

// NewLocalExecution opts in to the single harmless local fixture tool. The
// trusted host authenticates identities before constructing authority handles.
// No worker argument can select a command, environment, principal or reviewer.
func (p *SyntheticPrincipal) NewLocalExecution(r SyntheticRequest, b *execution.LocalFixtureBackend, recorder execution.Recorder) (*LocalExecution, error) {
	if p == nil || p.authority == nil || b == nil || recorder == nil || !syntheticExactText(reflect.ValueOf(r)) {
		return nil, execution.ErrDenied
	}
	if err := execution.ValidateLocalFixtureTask(r.Task); err != nil {
		return nil, err
	}
	if r.Action.Kind != "execute" || r.Action.Target != "fixture.txt" || syntheticHash(r.Action.Command) != syntheticHash(r.Task.Command) || r.Task.Image != b.Image() {
		return nil, execution.ErrDenied
	}
	_, _, ok := p.authority.scope(r.Task, r.Action)
	if !ok {
		return nil, execution.ErrDenied
	}
	data, err := json.Marshal(r)
	if err != nil || len(data) > proof.MaxEvidenceBytes/2 {
		return nil, execution.ErrDenied
	}
	var frozen SyntheticRequest
	if err = json.Unmarshal(data, &frozen); err != nil {
		return nil, err
	}
	return &LocalExecution{authority: p.authority, request: frozen, backend: b, recorder: recorder}, nil
}

// NewLoopbackExecution retains the existing durable Authority claim and runner
// for a host-pinned loopback HTTP capability. No generic backend is accepted.
func (p *SyntheticPrincipal) NewLoopbackExecution(r SyntheticRequest, b *execution.LoopbackHTTPBackend, recorder execution.Recorder) (*LocalExecution, error) {
	if p == nil || p.authority == nil || b == nil || recorder == nil || !syntheticExactText(reflect.ValueOf(r)) {
		return nil, execution.ErrDenied
	}
	if err := b.ValidateTask(r.Task); err != nil {
		return nil, err
	}
	if r.Action.Kind != "execute" || r.Action.Target != b.Endpoint() || syntheticHash(r.Action.Command) != syntheticHash(r.Task.Command) {
		return nil, execution.ErrDenied
	}
	if _, _, ok := p.authority.scope(r.Task, r.Action); !ok {
		return nil, execution.ErrDenied
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > proof.MaxEvidenceBytes/2 {
		return nil, execution.ErrDenied
	}
	var frozen SyntheticRequest
	if err := json.Unmarshal(raw, &frozen); err != nil {
		return nil, err
	}
	return &LocalExecution{authority: p.authority, request: frozen, backend: b, recorder: recorder}, nil
}

func (h *LocalExecution) Scope() (int64, string) {
	return h.request.Task.TenantID, h.request.Task.TaskID
}

// Run re-evaluates current grants and approvals under the existing SQLite writer
// transaction. Every attempt gets a fresh audit key; the frozen request key is
// the durable one-shot claim. Pauses can resume exactly; claimed work can never
// replay, including after process loss, new handles or historical Allow retries.
func (h *LocalExecution) Run(ctx context.Context) (execution.ExecutionResult, error) {
	if h == nil || h.authority == nil {
		return execution.ExecutionResult{}, execution.ErrDenied
	}
	h.mu.Lock()
	if h.cancel != nil {
		h.mu.Unlock()
		return execution.ExecutionResult{}, execution.ErrDenied
	}
	runCtx, cancel := context.WithCancel(ctx)
	h.cancel = cancel
	h.mu.Unlock()
	defer func() { cancel(); h.mu.Lock(); h.cancel = nil; h.mu.Unlock() }()
	a, r := h.authority, h.request
	out := execution.ExecutionResult{TaskID: r.Task.TaskID, TenantID: r.Task.TenantID, Status: "denied", Evaluation: "not_run", Approval: "not_requested", StartedAt: time.Now().UTC()}
	claimed := false
	d, err := a.transact(runCtx, a.fixture.Subject, "local-dispatch", uuid.NewString(), r, func(tx *sql.Tx, now time.Time) (SyntheticResult, error) {
		var n int
		if err := tx.QueryRowContext(runCtx, `SELECT COUNT(*) FROM synthetic_results WHERE tenant_id=? AND actor=? AND operation='local-cancel' AND request_digest=? AND json_extract(result_json,'$.State')='cancelled'`, a.fixture.TenantID, a.fixture.Subject, syntheticHash(r)).Scan(&n); err != nil {
			return SyntheticResult{}, err
		}
		if n > 0 {
			return syntheticDenied("local execution cancelled"), nil
		}
		if err := tx.QueryRowContext(runCtx, `SELECT COUNT(*) FROM synthetic_reservations WHERE tenant_id=? AND subject=? AND request_key=?`, a.fixture.TenantID, a.fixture.Subject, r.Key).Scan(&n); err != nil {
			return SyntheticResult{}, err
		}
		if n > 0 {
			return syntheticDenied("local execution already claimed; never replay"), nil
		}
		decision, err := a.reserveTx(runCtx, tx, r, now)
		if err == nil && decision.Outcome == execution.Allow {
			claimed = true
			decision.Reason = "bounded local dispatch claimed"
		}
		return decision, err
	})
	if err != nil {
		out.Status = "failed"
		if errors.Is(err, context.Canceled) {
			out.Status = "cancelled"
		}
		return out, err
	}
	if d.Outcome == execution.RequireHuman {
		out.Status = "awaiting_approval"
		out.Approval = "required"
		return out, execution.ErrApprovalRequired
	}
	if d.Outcome != execution.Allow || !claimed {
		if d.Reason == "local execution cancelled" {
			out.Status = "cancelled"
		}
		return out, execution.ErrDenied
	}
	out.Status = "failed"
	// The claim is committed before any tool effect. Failures after this point
	// retain it: release/cancel never authorize a retry of an ambiguous effect.
	if err = h.recorder.Record(execution.Event{Type: "authority.local_dispatch", TenantID: r.Task.TenantID, TaskID: r.Task.TaskID, At: time.Now().UTC(), Data: d}); err != nil {
		return out, err
	}
	m, err := execution.NewManager(a.guardian, h.recorder, h.backend)
	if err != nil {
		return out, err
	}
	out, err = m.Run(runCtx, r.Task)

	// Existing append-only audit/results commit to terminal evidence, not raw
	// fixture bytes or a fabricated verification result. No simulated settlement.
	terminal := struct {
		Request SyntheticRequest
		Result  execution.ExecutionResult
	}{r, out}
	recordCtx, recordCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer recordCancel()
	_, recordErr := a.transact(recordCtx, a.fixture.Subject, "local-result", r.Key, terminal, func(_ *sql.Tx, _ time.Time) (SyntheticResult, error) {
		outcome := execution.Deny
		if err == nil && out.Status == "awaiting_review" {
			outcome = execution.Allow
		}
		return SyntheticResult{Outcome: outcome, State: out.Status, Reason: "local result sha256:" + syntheticHash(out)}, nil
	})
	if recordErr != nil {
		out.Status = "failed"
	}
	if err == nil && recordErr == nil {
		encoded, _ := json.Marshal(out)
		var frozen execution.ExecutionResult
		_ = json.Unmarshal(encoded, &frozen)
		h.mu.Lock()
		h.result = &frozen
		h.decision = d
		h.mu.Unlock()
	}
	return out, errors.Join(err, recordErr)
}

// Cancel durably prevents future dispatch. It also cancels this handle's active
// command. Across processes the durable marker prevents starts; cancellation of
// an already started tool requires its host-owned context. No auto-replay.
func (h *LocalExecution) Cancel(ctx context.Context) error {
	if h == nil || h.authority == nil {
		return execution.ErrDenied
	}
	a, r := h.authority, h.request
	d, err := a.transact(ctx, a.fixture.Subject, "local-cancel", syntheticHash([]string{a.fixture.Principal, r.Key}), r, func(tx *sql.Tx, now time.Time) (SyntheticResult, error) {
		_, out, err := a.authorize(ctx, tx, r, now)
		if err != nil {
			return SyntheticResult{}, err
		}
		if out == execution.Deny {
			return syntheticDenied("cancel scope denied"), nil
		}
		return SyntheticResult{Outcome: execution.Allow, State: "cancelled", Reason: "local execution cancelled"}, nil
	})
	if err != nil {
		return err
	}
	if d.Outcome != execution.Allow {
		return execution.ErrDenied
	}
	h.mu.Lock()
	if h.cancel != nil {
		h.cancel()
	}
	h.mu.Unlock()
	return nil
}

// ProofRequest hands exact observed execution bytes to the EXISTING Proof
// contract. It neither verifies nor signs. RT-004's trusted verifier must obtain
// independent measurements and pin receipt expectations outside this handle.
// The result stays awaiting_review and does not mutate the supplied Finding.
func (h *LocalExecution) ProofRequest(f model.Finding) (proof.Request, error) {
	if h == nil {
		return proof.Request{}, execution.ErrDenied
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.result == nil || h.result.Status != "awaiting_review" || f.TenantID != h.request.Task.TenantID {
		return proof.Request{}, execution.ErrDenied
	}
	finding, err := proof.BindFinding(f)
	if err != nil {
		return proof.Request{}, err
	}
	observed, err := json.Marshal(h.result)
	if err != nil || len(observed) > proof.MaxEvidenceBytes {
		return proof.Request{}, execution.ErrDenied
	}
	action, err := json.Marshal(struct {
		Version, Principal, Subject, Reviewer, PolicyDigest string
		Request                                             SyntheticRequest
		Decision                                            SyntheticResult
		ResultDigest                                        [32]byte
	}{"zds-local-execution-v1", h.authority.fixture.Principal, h.authority.fixture.Subject, h.authority.fixture.Reviewer, h.authority.guardian.PolicyDigest(), h.request, h.decision, sha256.Sum256(observed)})
	if err != nil || len(action) > proof.MaxEvidenceBytes {
		return proof.Request{}, execution.ErrDenied
	}
	return proof.Request{RecordID: "proof:local:" + syntheticHash(action), Finding: f,
		Evidence:    []proof.EvidenceInput{{Reference: proof.EvidenceRef{ID: h.request.Key + "-result", Finding: finding, Digest: sha256.Sum256(observed), Kind: proof.Observation, Source: h.backend.Name(), Provenance: "execution.Manager; bounded local action; not independently verified", CollectedAt: h.result.StartedAt.Unix()}, Data: observed}},
		Remediation: proof.RemediationRef{ID: h.request.Key, Actor: h.authority.fixture.Subject, Kind: proof.ToolAction, Finding: finding, Digest: sha256.Sum256(action)}, RemediationData: action}, nil
}
