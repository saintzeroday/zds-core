package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/proof"
)

type localRecorder struct {
	mu        sync.Mutex
	events    []execution.Event
	fail      string
	onCommand func()
	journal   execution.Recorder
}

func (r *localRecorder) Record(e execution.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	if e.Type == "command.started" && r.onCommand != nil {
		r.onCommand()
	}
	if e.Type == r.fail {
		return errors.New("injected recorder failure")
	}
	if r.journal != nil {
		return r.journal.Record(e)
	}
	return nil
}
func (r *localRecorder) count(kind string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.events {
		if e.Type == kind {
			n++
		}
	}
	return n
}

type localFixture struct {
	s    *syntheticTest
	b    *execution.LocalFixtureBackend
	rec  *localRecorder
	h    *LocalExecution
	root string
}

func setupLocal(t *testing.T, approval bool, edit func(*execution.TaskSpec)) *localFixture {
	t.Helper()
	s := setupSynthetic(t, false, 10)
	root := t.TempDir()
	b, err := execution.NewLocalFixtureBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	s.task.Backend = b.Name()
	s.task.Image = b.Image()
	s.task.Command = execution.Command{Argv: []string{"sha256sum", "fixture.txt"}}
	s.task.Validation = []execution.Validation{{Name: "fixture-readback", Command: s.task.Command}}
	s.task.ExpectedArtifacts = []string{"sha256.txt"}
	if edit != nil {
		edit(&s.task)
	}
	s.action.Target = "fixture.txt"
	s.action.Command = s.task.Command
	s.f.Policy.Backend = b.Name()
	s.f.Policy.Images = []string{b.Image()}
	s.f.Policy.Validation = s.task.Validation
	s.f.Action = s.action
	s.p, s.reviewer, s.agent = handlesSynthetic(t, s.db, s.f)
	s.grant.ID = "local-grant"
	s.grant.RequireApproval = approval
	allowSynthetic(t)(s.p.Issue(syntheticContext, s.grant, s.task, s.action))
	s.req.Task = s.task
	s.req.Action = s.action
	s.req.GrantID = s.grant.ID
	if approval {
		s.req.ApprovalID = "local-approval"
	}
	journal, err := execution.NewJournal(filepath.Join(t.TempDir(), "execution.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := journal.Close(); err != nil {
			t.Error(err)
		}
	})
	rec := &localRecorder{journal: journal}
	h, err := s.p.NewLocalExecution(s.req, b, rec)
	if err != nil {
		t.Fatal(err)
	}
	return &localFixture{s: s, b: b, rec: rec, h: h, root: root}
}
func (f *localFixture) approve(t *testing.T) {
	t.Helper()
	allowSynthetic(t)(f.s.reviewer.Approve(syntheticContext, f.s.req, time.Unix(0, f.s.clock.Load()).Add(time.Minute)))
}
func localFinding() model.Finding {
	return model.Finding{ID: 1, TenantID: 1, AssetID: 1, State: model.StateInRemediation, FingerprintHash: model.Fingerprint("fixture", 1, "fixture.txt", "hash"), Scanner: "fixture"}
}

func TestLocalExecutionAllowEvidenceAndProofHandoff(t *testing.T) {
	f := setupLocal(t, false, nil)
	result, err := f.h.Run(syntheticContext)
	if err != nil || result.Status != "awaiting_review" || result.Approval != "pending" || len(result.Artifacts) != 1 || len(result.Commands) != 1 {
		t.Fatalf("%+v %v", result, err)
	}
	sum := sha256.Sum256(f.s.task.Inputs["fixture.txt"])
	want := hex.EncodeToString(sum[:]) + "  fixture.txt\n"
	if result.Commands[0].Stdout != want || string(result.Artifacts[0].Data) != want {
		t.Fatalf("real tool result %q", result.Commands[0].Stdout)
	}
	if f.rec.count("command.completed") != 2 || f.rec.count("environment.destroyed") != 1 || f.rec.count("authority.local_dispatch") != 1 {
		t.Fatal("missing measured lifecycle")
	}
	entries, err := os.ReadDir(f.root)
	if err != nil || len(entries) != 0 {
		t.Fatal("disposable environment not cleaned", err)
	}
	if scalarSynthetic(t, f.s.db, `SELECT COUNT(*) FROM synthetic_results WHERE operation='local-result'`) != 1 {
		t.Fatal("terminal evidence missing")
	}
	request, err := f.h.ProofRequest(localFinding())
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(request.Evidence[0].Data) != request.Evidence[0].Reference.Digest || sha256.Sum256(request.RemediationData) != request.Remediation.Digest {
		t.Fatal("handoff hashes mismatch")
	}
	t.Logf("observed real fixed-tool result: %s", request.Evidence[0].Data)
	t.Logf("existing Proof handoff action binding: %s", request.RemediationData)
	// Returned execution and handoff bytes cannot rewrite the retained evidence.
	result.Commands[0].Stdout = "forged"
	request.RemediationData[0] = 'x'
	request, err = f.h.ProofRequest(localFinding())
	if err != nil {
		t.Fatal(err)
	}
	var observed execution.ExecutionResult
	if err = json.Unmarshal(request.Evidence[0].Data, &observed); err != nil || observed.Commands[0].Stdout != want {
		t.Fatal("evidence aliases caller result")
	}
	anchor, err := chain.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer anchor.(interface{ Close() error }).Close()
	called := false
	pending := errors.New("independent verification belongs to RT-004")
	adapter, err := proof.New(anchor, proof.TrustedVerifier{ID: "independent-verifier", Checks: []proof.CheckExpectation{{Name: "fixture", ExpectedDigest: sum}}, Verify: func(_ context.Context, in proof.LifecycleInput, _ [32]byte) (proof.VerificationResult, error) {
		called = true
		if in.Remediation.Digest != request.Remediation.Digest {
			t.Error("Proof lost action binding")
		}
		return proof.VerificationResult{}, pending
	}})
	if err != nil {
		t.Fatal(err)
	}
	if receipt, err := adapter.Create(syntheticContext, request); err == nil || receipt != nil || !called {
		t.Fatal("handoff did not reach existing Proof verification boundary", err)
	}
	other := localFinding()
	other.TenantID = 2
	if _, err = f.h.ProofRequest(other); err == nil {
		t.Fatal("cross-tenant Proof input accepted")
	}
}

func TestLocalExecutionApprovalExactResume(t *testing.T) {
	f := setupLocal(t, true, nil)
	r, err := f.h.Run(syntheticContext)
	if !errors.Is(err, execution.ErrApprovalRequired) || r.Status != "awaiting_approval" || f.rec.count("command.started") != 0 {
		t.Fatal("approval did not pause", r, err)
	}
	if _, err = f.h.ProofRequest(localFinding()); err == nil {
		t.Fatal("unexecuted result reached Proof")
	}
	f.approve(t)
	// Reconstruct from trusted frozen input and the SAME DB/key after a pause.
	db := openSynthetic(t, f.s.path)
	p, _, _ := handlesSynthetic(t, db, f.s.f)
	h, err := p.NewLocalExecution(f.s.req, f.b, f.rec)
	if err != nil {
		t.Fatal(err)
	}
	r, err = h.Run(syntheticContext)
	if err != nil || r.Status != "awaiting_review" {
		t.Fatal("exact resume failed", r, err)
	}
	if _, err = f.h.Run(syntheticContext); !errors.Is(err, execution.ErrDenied) {
		t.Fatal("old handle replayed", err)
	}
	if f.rec.count("command.started") != 2 {
		t.Fatal("dispatch count changed")
	}
}

func TestLocalExecutionDenials(t *testing.T) {
	cases := []string{"missing grant", "revoked", "grant expiry", "approval expiry", "scope input", "scope environment", "scope action", "wrong principal", "wrong subject", "wrong reviewer", "self approval", "unclassified"}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			f := setupLocal(t, true, nil)
			f.approve(t)
			req := cloneSynthetic(f.s.req)
			p := f.s.p
			switch name {
			case "missing grant":
				req.GrantID = "missing"
			case "revoked":
				allowSynthetic(t)(p.Revoke(syntheticContext, "revoke-local", req.GrantID, req.GrantVersion))
			case "grant expiry":
				f.s.clock.Add(int64(2 * time.Hour))
			case "approval expiry":
				f.s.clock.Add(int64(time.Minute))
			case "scope input":
				req.Task.Inputs["fixture.txt"] = []byte("different public data")
			case "scope environment":
				req.Task.Image = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			case "scope action":
				req.Action.Target = "another.txt"
			case "wrong principal":
				ff := f.s.f
				ff.Principal = "another-owner"
				p, _, _ = handlesSynthetic(t, f.s.db, ff)
			case "wrong subject":
				req.Task.WorkerID = "another-worker"
			case "wrong reviewer":
				ff := f.s.f
				ff.Reviewer = "another-reviewer"
				p, _, _ = handlesSynthetic(t, f.s.db, ff)
			case "self approval":
				ff := f.s.f
				ff.Reviewer = ff.Subject
				if _, _, _, err := f.s.db.NewSyntheticAuthority(ff); err == nil {
					t.Fatal("self approval configured")
				}
				return
			case "unclassified":
				req.Action.Kind = "unknown"
			}
			h, err := p.NewLocalExecution(req, f.b, f.rec)
			if err == nil {
				_, err = h.Run(syntheticContext)
			}
			if err == nil || f.rec.count("command.started") != 0 {
				t.Fatal("denied scope dispatched", err)
			}
			if scalarSynthetic(t, f.s.db, `SELECT COUNT(*) FROM synthetic_reservations`) != 0 {
				t.Fatal("denied scope claimed")
			}
		})
	}
}

func TestLocalExecutionCancelFailureAndAudit(t *testing.T) {
	for _, name := range []string{"paused cancel", "context cancel", "output limit", "audit failure", "terminal audit failure"} {
		t.Run(name, func(t *testing.T) {
			f := setupLocal(t, name == "paused cancel", func(task *execution.TaskSpec) {
				if name == "output limit" {
					task.Limits.OutputBytes = 1
				}
			})
			ctx, cancel := context.WithCancel(syntheticContext)
			defer cancel()
			switch name {
			case "paused cancel":
				if err := f.h.Cancel(ctx); err != nil {
					t.Fatal(err)
				}
				f.approve(t)
			case "context cancel":
				f.rec.onCommand = cancel
			case "audit failure":
				f.rec.fail = "authority.local_dispatch"
			case "terminal audit failure":
				if _, err := f.s.db.conn.Exec(`CREATE TRIGGER fail_local_result BEFORE INSERT ON synthetic_results WHEN NEW.operation='local-result' BEGIN SELECT RAISE(ABORT,'injected terminal failure'); END`); err != nil {
					t.Fatal(err)
				}
			}
			r, err := f.h.Run(ctx)
			if err == nil {
				t.Fatal("failure reported success", r)
			}
			if name == "context cancel" && r.Status != "cancelled" {
				t.Fatal("cancellation state lost", r)
			}
			if name == "output limit" && (r.Status != "failed" || len(r.Commands) != 1 || !r.Commands[0].Truncated) {
				t.Fatal("real tool failure not captured", r)
			}
			if name == "output limit" && scalarSynthetic(t, f.s.db, `SELECT COUNT(*) FROM audit_events WHERE action='execution.local-result' AND success=0`) != 1 {
				t.Fatal("failed execution audit reported success")
			}
			if (name == "paused cancel" || name == "audit failure") && f.rec.count("command.started") != 0 {
				t.Fatal("dispatch after cancellation/audit failure")
			}
			if _, err = f.h.ProofRequest(localFinding()); err == nil {
				t.Fatal("failed work eligible for Proof")
			}
			h, err := f.s.p.NewLocalExecution(f.s.req, f.b, f.rec)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = h.Run(syntheticContext); !errors.Is(err, execution.ErrDenied) {
				t.Fatal("failed/cancelled work replayed", err)
			}
		})
	}
}

func TestLocalExecutionConcurrentClaim(t *testing.T) {
	f := setupLocal(t, true, nil)
	f.approve(t)
	db := openSynthetic(t, f.s.path)
	p, _, _ := handlesSynthetic(t, db, f.s.f)
	h, err := p.NewLocalExecution(f.s.req, f.b, f.rec)
	if err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, handle := range []*LocalExecution{f.h, h} {
		wg.Add(1)
		go func(h *LocalExecution) { defer wg.Done(); _, err := h.Run(syntheticContext); errs <- err }(handle)
	}
	wg.Wait()
	close(errs)
	allowed, denied := 0, 0
	for err := range errs {
		if err == nil {
			allowed++
		} else if errors.Is(err, execution.ErrDenied) {
			denied++
		} else {
			t.Fatal(err)
		}
	}
	if allowed != 1 || denied != 1 || f.rec.count("command.started") != 2 {
		t.Fatal("claim not exclusive", allowed, denied)
	}
}

func TestLocalExecutionClaimRollbackAndRelease(t *testing.T) {
	f := setupLocal(t, true, nil)
	f.approve(t)
	if _, err := f.s.db.conn.Exec(`CREATE TRIGGER fail_dispatch BEFORE INSERT ON synthetic_results WHEN NEW.operation='local-dispatch' BEGIN SELECT RAISE(ABORT,'injected dispatch audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.Run(syntheticContext); err == nil {
		t.Fatal("failed audit allowed dispatch")
	}
	if f.rec.count("command.started") != 0 || scalarSynthetic(t, f.s.db, `SELECT COUNT(*) FROM synthetic_reservations`) != 0 {
		t.Fatal("claim did not roll back")
	}
	if scalarSynthetic(t, f.s.db, `SELECT COUNT(*) FROM synthetic_approvals WHERE consumed_key IS NOT NULL`) != 0 {
		t.Fatal("approval consumed without claim")
	}
	if _, err := f.s.db.conn.Exec(`DROP TRIGGER fail_dispatch`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.Run(syntheticContext); err != nil {
		t.Fatal("exact retry after rollback failed", err)
	}
	allowSynthetic(t)(f.s.agent.Release(syntheticContext, "release-local", f.s.req))
	if _, err := f.h.Run(syntheticContext); !errors.Is(err, execution.ErrDenied) {
		t.Fatal("release authorized replay", err)
	}
}

func TestLocalExecutionWrongPrincipalCannotCancel(t *testing.T) {
	f := setupLocal(t, false, nil)
	wrong := f.s.f
	wrong.Principal = "different-owner"
	p, _, _ := handlesSynthetic(t, f.s.db, wrong)
	h, err := p.NewLocalExecution(f.s.req, f.b, f.rec)
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Cancel(syntheticContext); !errors.Is(err, execution.ErrDenied) {
		t.Fatal("wrong principal cancelled", err)
	}
	if _, err = f.h.Run(syntheticContext); err != nil {
		t.Fatal("denied cancellation poisoned legitimate dispatch", err)
	}
}
