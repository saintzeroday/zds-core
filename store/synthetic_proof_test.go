package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/proof"
)

// Reuse the existing real SQLite authority fixture; only the integration's
// independent synthetic measurement and embedded chain are added here.
func receiptSynthetic(t *testing.T, s *syntheticTest, r SyntheticRequest, units int64, mutate func(*proof.Request)) ([]byte, proof.Expectations) {
	t.Helper()
	f := model.Finding{ID: 7, TenantID: s.f.TenantID, AssetID: 3, Scanner: "synthetic", Title: "disposable", State: model.StateInRemediation}
	f.FingerprintHash = model.Fingerprint(f.Scanner, f.AssetID, "fixture", "7")
	finding, err := proof.BindFinding(f)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := s.p.ProofSettlementBinding(r, units)
	if err != nil {
		t.Fatal(err)
	}
	evidence := func(id, data string) proof.EvidenceInput {
		return proof.EvidenceInput{Reference: proof.EvidenceRef{ID: id, Finding: finding, Digest: chain.Hash([]byte(data)), Kind: proof.Observation, Source: "synthetic collector", Provenance: "disposable independent measurement", CollectedAt: 1}, Data: []byte(data)}
	}
	req := proof.Request{RecordID: "proof:" + r.Key, Finding: f, Evidence: []proof.EvidenceInput{evidence("before", "before")}, Remediation: proof.RemediationRef{ID: r.Key, Actor: s.f.Subject, Kind: proof.ToolAction, Finding: finding, Digest: chain.Hash(binding)}, RemediationData: binding}
	checks := []proof.CheckExpectation{{Name: "measurement", ExpectedDigest: chain.Hash([]byte("after"))}}
	v := proof.TrustedVerifier{ID: "independent-verifier", Checks: checks, Verify: func(_ context.Context, _ proof.LifecycleInput, input [32]byte) (proof.VerificationResult, error) {
		after := evidence("after", "after")
		return proof.VerificationResult{InputDigest: input, Checks: []proof.CheckReceipt{{Name: checks[0].Name, ExpectedDigest: checks[0].ExpectedDigest, ActualDigest: chain.Hash(after.Data), Passed: true}}, Evidence: after}, nil
	}}
	if mutate != nil {
		mutate(&req)
	}
	a, err := chain.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.(interface{ Close() error }).Close() })
	adapter, err := proof.New(a, v)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := adapter.Create(syntheticContext, req)
	if err != nil {
		t.Fatal(err)
	}
	// Pin through the trusted, freshly created local ledger before providing
	// portable bytes to the untrusted consumer. Never adopt a submitted key.
	local, err := a.(chain.ProofExporter).ExportProof(req.RecordID)
	if err != nil {
		t.Fatal(err)
	}
	expect := proof.Expectations{RecordID: req.RecordID, Finding: finding, VerifierID: v.ID, Checks: checks, SigningKey: append(ed25519.PublicKey(nil), local.Block.SignerPubKey[:]...)}
	raw, err := proof.Encode(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proof.VerifyOffline(raw, expect); err != nil {
		t.Fatal(err)
	}
	return raw, expect
}

func handleProofSynthetic(t *testing.T, p *SyntheticPrincipal, r SyntheticRequest, units int64, expect proof.Expectations) *SyntheticProofSettlement {
	t.Helper()
	h, err := p.NewProofSettlement(r, units, expect)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func unchangedConsumptionSynthetic(t *testing.T, before map[string]string, db *DB) {
	t.Helper()
	after := snapshotSynthetic(t, db)
	for _, table := range []string{"synthetic_budgets", "synthetic_grants", "synthetic_approvals", "synthetic_reservations"} {
		if before[table] != after[table] {
			t.Fatalf("receipt rejection changed %s", table)
		}
	}
}

func TestSyntheticProofEndToEndReopenAndEvidence(t *testing.T) {
	s := setupSynthetic(t, true, 10)
	s.req.MaxUnits, s.req.ApprovalID = 7, "approval"
	allowSynthetic(t)(s.reviewer.Approve(syntheticContext, s.req, s.grant.ExpiresAt))
	raw, expect := receiptSynthetic(t, s, s.req, 4, nil)
	allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	s.db = openSynthetic(t, s.path)
	s.p, s.reviewer, s.agent = handlesSynthetic(t, s.db, s.f)
	balanceSynthetic(t, s, 0, 7)
	h := handleProofSynthetic(t, s.p, s.req, 4, expect)
	settled := allowSynthetic(t)(h.Settle(syntheticContext, "consume", raw))
	if settled.State != "settled" || settled.Units != 4 {
		t.Fatal(settled)
	}
	balanceSynthetic(t, s, 4, 0)
	var operation, digest, resultJSON, metadata string
	err := s.db.conn.QueryRow(`SELECT r.operation,r.request_digest,r.result_json,a.metadata FROM synthetic_results r JOIN audit_events a ON a.id=r.audit_id WHERE r.audit_id=?`, settled.AuditID).Scan(&operation, &digest, &resultJSON, &metadata)
	if err != nil || operation != "proof-settle" || digest != settled.RequestDigest {
		t.Fatalf("missing persisted proof operation: %s %s %v", operation, digest, err)
	}
	receiptHash := sha256.Sum256(raw)
	binding, _ := s.p.ProofSettlementBinding(s.req, 4)
	bindingHash := sha256.Sum256(binding)
	for _, encoded := range []string{resultJSON, metadata} {
		if !strings.Contains(encoded, hex.EncodeToString(receiptHash[:])) || !strings.Contains(encoded, hex.EncodeToString(bindingHash[:])) || !strings.Contains(encoded, settled.RequestDigest) || strings.Contains(encoded, "synthetic public fixture") || strings.Contains(encoded, "synthetic-target") {
			t.Fatal("missing hash linkage or raw task leaked into evidence")
		}
	}
	allowSynthetic(t)(s.p.Revoke(syntheticContext, "revoke", s.grant.ID, 1))
	s.clock.Add(int64(3 * time.Hour))
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	s.db = openSynthetic(t, s.path)
	s.p, s.reviewer, s.agent = handlesSynthetic(t, s.db, s.f)
	h = handleProofSynthetic(t, s.p, s.req, 4, expect)
	before := snapshotSynthetic(t, s.db)
	if got := allowSynthetic(t)(h.Settle(syntheticContext, "consume", raw)); got != settled {
		t.Fatal("historical retry changed after reopen/revoke/expiry")
	}
	if !reflect.DeepEqual(before, snapshotSynthetic(t, s.db)) {
		t.Fatal("identical retry appended evidence or changed state")
	}
	denySynthetic(t)(h.Settle(syntheticContext, "fresh-consume", raw))
	denySynthetic(t)(h.Release(syntheticContext, "release"))
	balanceSynthetic(t, s, 4, 0)
}

func TestSyntheticProofInvalidReceiptsDoNotConsume(t *testing.T) {
	s := setupSynthetic(t, true, 5)
	s.req.ApprovalID = "approval"
	allowSynthetic(t)(s.reviewer.Approve(syntheticContext, s.req, s.grant.ExpiresAt))
	raw, expect := receiptSynthetic(t, s, s.req, 1, nil)
	h := handleProofSynthetic(t, s.p, s.req, 1, expect)
	// Before reserve, a bad receipt cannot consume the unused approval either.
	before := snapshotSynthetic(t, s.db)
	denySynthetic(t)(h.Settle(syntheticContext, "pre-reserve", nil))
	unchangedConsumptionSynthetic(t, before, s.db)
	allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
	cases := map[string]func(*proof.Receipt){
		"tenant":      func(r *proof.Receipt) { r.Lifecycle.Input.Finding.TenantID++ },
		"record":      func(r *proof.Receipt) { r.Lifecycle.Input.RecordID = "proof:other" },
		"finding":     func(r *proof.Receipt) { r.Lifecycle.Input.Finding.FindingID++ },
		"actor":       func(r *proof.Receipt) { r.Lifecycle.Input.Remediation.Actor = "other" },
		"signature":   func(r *proof.Receipt) { r.Anchor.Block.Signature[0] ^= 1 },
		"failed":      func(r *proof.Receipt) { r.Lifecycle.Verification.Checks[0].Passed = false },
		"measurement": func(r *proof.Receipt) { r.Lifecycle.Verification.Checks[0].ActualDigest[0] ^= 1 },
		"checks":      func(r *proof.Receipt) { r.Lifecycle.Verification.Checks = nil },
		"verifier":    func(r *proof.Receipt) { r.Lifecycle.Verification.VerifierID = "self-report" },
		"action":      func(r *proof.Receipt) { r.Lifecycle.Input.Remediation.Digest[0] ^= 1 },
	}
	invalid := map[string][]byte{"missing": nil, "empty": {}, "text": []byte("success, approved"), "altered": append(append([]byte(nil), raw...), ' ')}
	for name, mutate := range cases {
		var r proof.Receipt
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		mutate(&r)
		b, err := proof.Encode(&r)
		if err != nil {
			t.Fatal(err)
		}
		invalid[name] = b
	}
	for name, raw := range invalid {
		t.Run(name, func(t *testing.T) {
			before := snapshotSynthetic(t, s.db)
			r := denySynthetic(t)(h.Settle(syntheticContext, name, raw))
			unchangedConsumptionSynthetic(t, before, s.db)
			if got := denySynthetic(t)(h.Settle(syntheticContext, name, raw)); got != r {
				t.Fatal("denial replay changed")
			}
		})
	}
	before = snapshotSynthetic(t, s.db)
	if r, err := h.Settle(syntheticContext, "oversized", make([]byte, proof.MaxReceiptBytes+1)); err == nil || r != (SyntheticResult{}) {
		t.Fatal("oversized receipt accepted")
	}
	if !reflect.DeepEqual(before, snapshotSynthetic(t, s.db)) {
		t.Fatal("oversized receipt wrote state")
	}
	denySynthetic(t)(h.Settle(syntheticContext, "missing", raw)) // changed payload cannot replace denial
	allowSynthetic(t)(h.Settle(syntheticContext, "valid", raw))
	balanceSynthetic(t, s, 1, 0)
}

func TestSyntheticProofTrustedPolicyAndSignedScope(t *testing.T) {
	s := setupSynthetic(t, false, 20)
	s.req.MaxUnits = 3
	raw, expect := receiptSynthetic(t, s, s.req, 2, nil)
	allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
	for name, change := range map[string]func(*proof.Expectations){
		"key":      func(e *proof.Expectations) { e.SigningKey[0] ^= 1 },
		"record":   func(e *proof.Expectations) { e.RecordID = "proof:other" },
		"finding":  func(e *proof.Expectations) { e.Finding.Digest[0] ^= 1 },
		"verifier": func(e *proof.Expectations) { e.VerifierID = "different-verifier" },
		"check":    func(e *proof.Expectations) { e.Checks[0].ExpectedDigest[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			e := expect
			e.SigningKey = append(ed25519.PublicKey(nil), e.SigningKey...)
			e.Checks = append([]proof.CheckExpectation(nil), e.Checks...)
			change(&e)
			h := handleProofSynthetic(t, s.p, s.req, 2, e)
			before := snapshotSynthetic(t, s.db)
			denySynthetic(t)(h.Settle(syntheticContext, name, raw))
			unchangedConsumptionSynthetic(t, before, s.db)
		})
	}
	for name, change := range map[string]func(*SyntheticRequest){
		"reservation": func(r *SyntheticRequest) { r.Key = "other" },
		"grant":       func(r *SyntheticRequest) { r.GrantID = "other-grant" },
		"version":     func(r *SyntheticRequest) { r.GrantVersion++ },
		"maximum":     func(r *SyntheticRequest) { r.MaxUnits++ },
		"approval":    func(r *SyntheticRequest) { r.ApprovalID = "other" },
		"candidate":   func(r *SyntheticRequest) { r.Task.BaseRevision = strings.Repeat("b", 40) },
		"input":       func(r *SyntheticRequest) { r.Task.Inputs["fixture.txt"] = []byte("other") },
	} {
		t.Run(name, func(t *testing.T) {
			r := cloneSynthetic(s.req)
			change(&r)
			h := handleProofSynthetic(t, s.p, r, 2, expect)
			before := snapshotSynthetic(t, s.db)
			got := denySynthetic(t)(h.Settle(syntheticContext, name, raw))
			if got.Reason != "synthetic receipt scope mismatch" {
				t.Fatal(got)
			}
			unchangedConsumptionSynthetic(t, before, s.db)
		})
	}
	for _, units := range []int64{0, 1, 3} {
		h := handleProofSynthetic(t, s.p, s.req, units, expect)
		denySynthetic(t)(h.Settle(syntheticContext, fmt.Sprint("units-", units), raw))
	}
	// Even valid, independently signed receipts may describe the wrong action
	// or actor. Signature integrity alone must never authorize consumption.
	for _, kind := range []string{"actor", "action", "id"} {
		t.Run("signed-"+kind, func(t *testing.T) {
			b, e := receiptSynthetic(t, s, s.req, 2, func(r *proof.Request) {
				switch kind {
				case "actor":
					r.Remediation.Actor = "unrelated-agent"
				case "id":
					r.Remediation.ID = "other-reservation"
				case "action":
					r.RemediationData = []byte("self-reported success")
					r.Remediation.Digest = chain.Hash(r.RemediationData)
				}
			})
			h := handleProofSynthetic(t, s.p, s.req, 2, e)
			got := denySynthetic(t)(h.Settle(syntheticContext, "signed-"+kind, b))
			if got.Reason != "synthetic receipt scope mismatch" {
				t.Fatal(got)
			}
		})
	}
	balanceSynthetic(t, s, 0, 3)
	allowSynthetic(t)(handleProofSynthetic(t, s.p, s.req, 2, expect).Settle(syntheticContext, "correct", raw))
}

func TestSyntheticProofNoScopeOrRoleWidening(t *testing.T) {
	s := setupSynthetic(t, false, 10)
	raw, expect := receiptSynthetic(t, s, s.req, 1, nil)
	allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
	for _, field := range []string{"Principal", "Reviewer", "BudgetID", "Subject"} {
		t.Run(field, func(t *testing.T) {
			f := s.f
			reflect.ValueOf(&f).Elem().FieldByName(field).SetString("other")
			p, _, _ := handlesSynthetic(t, s.db, f)
			r := cloneSynthetic(s.req)
			if field == "Subject" {
				r.Task.WorkerID = f.Subject
			}
			h := handleProofSynthetic(t, p, r, 1, expect)
			before := snapshotSynthetic(t, s.db)
			denySynthetic(t)(h.Settle(syntheticContext, field, raw))
			unchangedConsumptionSynthetic(t, before, s.db)
		})
	}
	for name, change := range map[string]func(*SyntheticRequest){
		"tenant": func(r *SyntheticRequest) { r.Task.TenantID++ },
		"actor":  func(r *SyntheticRequest) { r.Task.WorkerID = "other" },
		"task":   func(r *SyntheticRequest) { r.Task.TaskID = "other" },
		"action": func(r *SyntheticRequest) { r.Action.Target = "other" },
		"utf8":   func(r *SyntheticRequest) { r.Task.Prompt = string([]byte{0xff}) },
	} {
		t.Run(name, func(t *testing.T) {
			r := cloneSynthetic(s.req)
			change(&r)
			if h, err := s.p.NewProofSettlement(r, 1, expect); err == nil || h != nil {
				t.Fatal("widened constructor")
			}
		})
	}
	for _, units := range []int64{-1, 2} {
		if h, err := s.p.NewProofSettlement(s.req, units, expect); err == nil || h != nil {
			t.Fatal("unbounded units")
		}
	}
	for _, mode := range []string{"empty", "tenant", "key", "checks", "self"} {
		e := expect
		switch mode {
		case "empty":
			e = proof.Expectations{}
		case "tenant":
			e.Finding.TenantID++
		case "key":
			e.SigningKey = nil
		case "checks":
			e.Checks = nil
		case "self":
			e.VerifierID = s.f.Subject
		}
		if h, err := s.p.NewProofSettlement(s.req, 1, e); err == nil || h != nil {
			t.Fatal("missing trusted expectations", mode)
		}
	}
	h := handleProofSynthetic(t, s.p, s.req, 1, expect)
	if reflect.TypeOf(h).NumMethod() != 2 {
		t.Fatal("unexpected worker management surface")
	}
	//lint:ignore SA9005 deliberately proves no capability state is serialized
	encoded, err := json.Marshal(h)
	if err != nil || string(encoded) != "{}" {
		t.Fatal("exported capability state")
	}
	var forged SyntheticProofSettlement
	//lint:ignore SA9005 deliberately proves forged JSON cannot set unexported fields
	if err := json.Unmarshal([]byte(`{"authority":{"role":"principal"}}`), &forged); err != nil {
		t.Fatal(err)
	}
	for _, h := range []*SyntheticProofSettlement{nil, {}, &forged} {
		if r, err := h.Settle(syntheticContext, "forged", raw); err == nil || r != (SyntheticResult{}) {
			t.Fatal("forged settlement")
		}
		if r, err := h.Release(syntheticContext, "forged"); err == nil || r != (SyntheticResult{}) {
			t.Fatal("forged release")
		}
	}
	// Caller mutation after construction must not change request, checks or key.
	s.req.Task.Inputs["fixture.txt"][0] ^= 1
	s.req.Task.Command.Argv[0] = "false"
	expect.Checks[0].ExpectedDigest[0] ^= 1
	expect.SigningKey[0] ^= 1
	allowSynthetic(t)(h.Settle(syntheticContext, "copied", raw))
}

func TestSyntheticProofExpiryRevocationApprovalAndRelease(t *testing.T) {
	for _, mode := range []string{"revoked", "grant-expiry", "fixture-expiry", "approval-expiry", "missing-approval", "no-reservation"} {
		t.Run(mode, func(t *testing.T) {
			s := setupSynthetic(t, true, 10)
			s.req.ApprovalID = "approval"
			expiry := s.f.Now().Add(time.Minute)
			allowSynthetic(t)(s.reviewer.Approve(syntheticContext, s.req, expiry))
			raw, expect := receiptSynthetic(t, s, s.req, 1, nil)
			if mode != "no-reservation" {
				allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
			}
			h := handleProofSynthetic(t, s.p, s.req, 1, expect)
			switch mode {
			case "revoked":
				allowSynthetic(t)(s.p.Revoke(syntheticContext, "revoke", s.grant.ID, 1))
			case "grant-expiry":
				s.clock.Add(int64(time.Hour))
			case "fixture-expiry":
				s.clock.Add(int64(2 * time.Hour))
			case "approval-expiry":
				s.clock.Add(int64(time.Minute))
			case "missing-approval":
				if _, err := s.db.conn.Exec(`DELETE FROM synthetic_approvals`); err != nil {
					t.Fatal(err)
				}
			}
			before := snapshotSynthetic(t, s.db)
			denySynthetic(t)(h.Settle(syntheticContext, "settle", raw))
			unchangedConsumptionSynthetic(t, before, s.db)
			if mode != "no-reservation" {
				allowSynthetic(t)(h.Release(syntheticContext, "release"))
				denySynthetic(t)(h.Settle(syntheticContext, "after-release", raw))
			}
			balanceSynthetic(t, s, 0, 0)
		})
	}
}

func TestSyntheticProofConcurrentConsumption(t *testing.T) {
	for _, mode := range []string{"same-key", "different-key", "release", "revoke"} {
		t.Run(mode, func(t *testing.T) {
			s := setupSynthetic(t, false, 1)
			raw, expect := receiptSynthetic(t, s, s.req, 1, nil)
			allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
			p2, _, _ := handlesSynthetic(t, openSynthetic(t, s.path), s.f)
			h1 := handleProofSynthetic(t, s.p, s.req, 1, expect)
			h2 := handleProofSynthetic(t, p2, s.req, 1, expect)
			var results [2]SyntheticResult
			var errs [2]error
			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); <-start; results[0], errs[0] = h1.Settle(syntheticContext, "consume", raw) }()
			go func() {
				defer wg.Done()
				<-start
				switch mode {
				case "same-key":
					results[1], errs[1] = h2.Settle(syntheticContext, "consume", raw)
				case "different-key":
					results[1], errs[1] = h2.Settle(syntheticContext, "other", raw)
				case "release":
					results[1], errs[1] = h2.Release(syntheticContext, "release")
				case "revoke":
					results[1], errs[1] = p2.Revoke(syntheticContext, "revoke", s.grant.ID, 1)
				}
			}()
			close(start)
			wg.Wait()
			for _, err := range errs {
				if err != nil {
					t.Fatal(err)
				}
			}
			if mode == "same-key" {
				if results[0] != results[1] || results[0].Outcome != execution.Allow {
					t.Fatal(results)
				}
			} else if mode != "revoke" && (results[0].Outcome == execution.Allow) == (results[1].Outcome == execution.Allow) {
				t.Fatal("expected exactly one effect", results)
			}
			if mode == "revoke" && results[1].Outcome != execution.Allow {
				t.Fatal(results)
			}
			b, err := s.agent.Balance(syntheticContext)
			if err != nil || b.Committed+b.Outstanding > 1 {
				t.Fatal(b, err)
			}
			if results[0].Outcome == execution.Allow && b.Committed != 1 {
				t.Fatal(b)
			}
			if n := scalarSynthetic(t, s.db, `SELECT count(*) FROM synthetic_results WHERE operation='proof-settle' AND json_extract(result_json,'$.Outcome')='allow'`); n > 1 {
				t.Fatal("multiple proof effects")
			}
		})
	}
}

func TestSyntheticProofRollbackAndCancellation(t *testing.T) {
	for _, mode := range []string{"budget", "reservation", "audit", "result", "commit", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			s := setupSynthetic(t, true, 3)
			s.req.ApprovalID = "approval"
			allowSynthetic(t)(s.reviewer.Approve(syntheticContext, s.req, s.grant.ExpiresAt))
			allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
			raw, expect := receiptSynthetic(t, s, s.req, 1, nil)
			h := handleProofSynthetic(t, s.p, s.req, 1, expect)
			before := snapshotSynthetic(t, s.db)
			sql := map[string]string{
				"budget":      `CREATE TRIGGER proof_fault BEFORE UPDATE OF committed ON synthetic_budgets BEGIN SELECT RAISE(ABORT,'injected'); END`,
				"reservation": `CREATE TRIGGER proof_fault BEFORE UPDATE ON synthetic_reservations BEGIN SELECT RAISE(ABORT,'injected'); END`,
				"audit":       `CREATE TRIGGER proof_fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'injected'); END`,
				"result":      `CREATE TRIGGER proof_fault BEFORE INSERT ON synthetic_results BEGIN SELECT RAISE(ABORT,'injected'); END`,
				"commit":      `CREATE TABLE proof_commit_fault(id INTEGER REFERENCES tenants(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER proof_fault AFTER INSERT ON synthetic_results BEGIN INSERT INTO proof_commit_fault VALUES(99999); END`,
			}
			ctx := syntheticContext
			if mode == "cancel" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			} else if _, err := s.db.conn.Exec(sql[mode]); err != nil {
				t.Fatal(err)
			}
			if r, err := h.Settle(ctx, "consume", raw); err == nil || r != (SyntheticResult{}) {
				t.Fatal("fault returned success", r, err)
			}
			if after := snapshotSynthetic(t, openSynthetic(t, s.path)); !reflect.DeepEqual(before, after) {
				t.Fatal("partial effect/evidence after rollback")
			}
			if mode != "cancel" {
				if _, err := s.db.conn.Exec(`DROP TRIGGER proof_fault`); err != nil {
					t.Fatal(err)
				}
			}
			allowSynthetic(t)(h.Settle(syntheticContext, "consume", raw))
			balanceSynthetic(t, s, 1, 0)
		})
	}
}

func TestSyntheticProofPrecisionAndConflictingIdempotency(t *testing.T) {
	s := setupSynthetic(t, false, math.MaxInt64)
	s.req.MaxUnits = math.MaxInt64
	units := int64(math.MaxInt64 - 1)
	raw, expect := receiptSynthetic(t, s, s.req, units, nil)
	allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
	h := handleProofSynthetic(t, s.p, s.req, units, expect)
	allowSynthetic(t)(h.Settle(syntheticContext, "consume", raw))
	balanceSynthetic(t, s, units, 0)
	changed := handleProofSynthetic(t, s.p, s.req, units-1, expect)
	if r := denySynthetic(t)(changed.Settle(syntheticContext, "consume", raw)); r.Reason != "idempotency payload mismatch" {
		t.Fatal(r)
	}
	r := cloneSynthetic(s.req)
	r.Key = "another-reservation"
	changed = handleProofSynthetic(t, s.p, r, units, expect)
	if r := denySynthetic(t)(changed.Settle(syntheticContext, "consume", raw)); r.Reason != "idempotency payload mismatch" {
		t.Fatal(r)
	}
	if r := denySynthetic(t)(h.Settle(syntheticContext, "consume", nil)); r.Reason != "idempotency payload mismatch" {
		t.Fatal(r)
	}
	// A separate valid signed receipt for the same request still conflicts:
	// exact bytes AND trusted key policy are part of the operation commitment.
	raw2, expect2 := receiptSynthetic(t, s, s.req, units, nil)
	changed = handleProofSynthetic(t, s.p, s.req, units, expect2)
	if r := denySynthetic(t)(changed.Settle(syntheticContext, "consume", raw2)); r.Reason != "idempotency payload mismatch" {
		t.Fatal(r)
	}
	balanceSynthetic(t, s, units, 0)
}

func TestSyntheticProofReceiptReuseAcrossReservedScopes(t *testing.T) {
	s := setupSynthetic(t, false, 10)
	raw, expect := receiptSynthetic(t, s, s.req, 1, nil)
	allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
	allowSynthetic(t)(handleProofSynthetic(t, s.p, s.req, 1, expect).Settle(syntheticContext, "consume", raw))
	// A second, otherwise fully authorized reservation cannot borrow the first
	// receipt, even after every capability and DB handle has been reconstructed.
	r := cloneSynthetic(s.req)
	r.Key = "second-reservation"
	g := s.grant
	g.ID, g.Version = "second-grant", 2
	r.GrantID, r.GrantVersion = g.ID, g.Version
	allowSynthetic(t)(s.p.Issue(syntheticContext, g, r.Task, r.Action))
	allowSynthetic(t)(s.agent.Reserve(syntheticContext, r))
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	s.db = openSynthetic(t, s.path)
	s.p, s.reviewer, s.agent = handlesSynthetic(t, s.db, s.f)
	before := snapshotSynthetic(t, s.db)
	h := handleProofSynthetic(t, s.p, r, 1, expect)
	denySynthetic(t)(h.Settle(syntheticContext, "second-consume", raw))
	unchangedConsumptionSynthetic(t, before, s.db)
	balanceSynthetic(t, s, 1, 1)
	allowSynthetic(t)(h.Release(syntheticContext, "cancel-second"))
	// Same IDs, same request and same unit count in an independently configured
	// tenant still cannot consume the original tenant's receipt.
	if _, err := s.db.conn.Exec(`INSERT INTO tenants(id,name,slug) VALUES(2,'synthetic second','synthetic-second')`); err != nil {
		t.Fatal(err)
	}
	s2 := setupSyntheticDB(t, false, 10, s.db, s.path, 2)
	allowSynthetic(t)(s2.agent.Reserve(syntheticContext, s2.req))
	expect2 := expect
	expect2.Finding.TenantID = 2 // trusted test policy, deliberately mismatching receipt
	h2 := handleProofSynthetic(t, s2.p, s2.req, 1, expect2)
	before = snapshotSynthetic(t, s.db)
	denySynthetic(t)(h2.Settle(syntheticContext, "consume", raw))
	unchangedConsumptionSynthetic(t, before, s.db)
	balanceSynthetic(t, s, 1, 0)
	balanceSynthetic(t, s2, 0, 1)
}

func TestSyntheticProofClockAfterWriterLockAndLegacyCompatibility(t *testing.T) {
	s := setupSynthetic(t, false, 3)
	raw, expect := receiptSynthetic(t, s, s.req, 1, nil)
	allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
	p2, _, _ := handlesSynthetic(t, openSynthetic(t, s.path), s.f)
	h := handleProofSynthetic(t, p2, s.req, 1, expect)
	tx, err := s.db.conn.BeginTx(syntheticContext, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE synthetic_budgets SET limit_units=limit_units`); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var result SyntheticResult
	var settleErr error
	go func() { result, settleErr = h.Settle(syntheticContext, "expired", raw); close(done) }()
	s.clock.Add(int64(time.Hour))
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	<-done
	if settleErr != nil || result.Outcome != execution.Deny {
		t.Fatal("stale authority", result, settleErr)
	}
	balanceSynthetic(t, s, 0, 1)
	allowSynthetic(t)(h.Release(syntheticContext, "release"))
	s = setupSynthetic(t, false, 3)
	raw, expect = receiptSynthetic(t, s, s.req, 1, nil)
	allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
	h = handleProofSynthetic(t, s.p, s.req, 1, expect)
	// Opt-in does not silently change historical SyntheticAgent semantics.
	legacy := allowSynthetic(t)(s.agent.Settle(syntheticContext, "same-key", s.req, 1))
	if strings.Contains(legacy.Reason, "receipt") {
		t.Fatal("legacy falsely claims proof")
	}
	denySynthetic(t)(h.Settle(syntheticContext, "same-key", raw))
	if n := scalarSynthetic(t, s.db, `SELECT count(*) FROM synthetic_results WHERE request_key='same-key'`); n != 2 {
		t.Fatal("legacy/proof namespaces collided")
	}
	balanceSynthetic(t, s, 1, 0)
}
