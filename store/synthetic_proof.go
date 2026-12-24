package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/proof"
)

const syntheticProofVersion = "synthetic-proof-settlement-v1"

// SyntheticProofSettlement is an opt-in, host-created capability for ONE exact
// reservation and amount. Give a worker only this handle, never the principal,
// reviewer, legacy agent or DB. It cannot reserve, choose scope/trust, or settle
// without a matching independently verified receipt. It is not real dispatch,
// payment authority, remote identity, or a retrofit of legacy Settle.
type SyntheticProofSettlement struct {
	authority *syntheticAuthority
	request   SyntheticRequest
	units     int64
	expect    proof.Expectations
	binding   [32]byte
}

// ProofSettlementBinding returns the exact action-record bytes the trusted host
// must give Proof as RemediationData (ID=request.Key, Actor=fixture.Subject).
// This is a commitment to simulation scope, not evidence an action took place.
// The independent verifier must measure the result under its own trusted policy.
// No receipt or model input supplies these expectations or authority identities.
func (p *SyntheticPrincipal) ProofSettlementBinding(r SyntheticRequest, units int64) ([]byte, error) {
	if p == nil || p.authority == nil {
		return nil, fmt.Errorf("synthetic authority unavailable")
	}
	a, f := p.authority, p.authority.fixture
	if !syntheticExactText(reflect.ValueOf(r)) || !syntheticID.MatchString(r.Key) ||
		!syntheticID.MatchString(r.GrantID) || r.GrantVersion < 1 ||
		r.ApprovalID != "" && !syntheticID.MatchString(r.ApprovalID) ||
		r.MaxUnits < 1 || r.MaxUnits > f.MaxReservationUnits || units < 0 || units > r.MaxUnits {
		return nil, fmt.Errorf("invalid synthetic proof scope")
	}
	if _, _, ok := a.scope(r.Task, r.Action); !ok {
		return nil, fmt.Errorf("synthetic proof outside trusted scope")
	}
	// Retain the complete request encoding, including binary inputs and exact
	// task/action/approval/reservation identities. Never convert units to float.
	b, err := json.Marshal(struct {
		Version                                string
		TenantID                               int64
		Principal, Subject, Reviewer, BudgetID string
		LimitUnits, MaxReservationUnits        int64
		NotBefore, ExpiresAt                   time.Time
		PolicyDigest, ActionDigest             string
		Request                                SyntheticRequest
		Units                                  int64
	}{syntheticProofVersion, f.TenantID, f.Principal, f.Subject, f.Reviewer, f.BudgetID,
		f.LimitUnits, f.MaxReservationUnits, f.NotBefore.UTC(), f.ExpiresAt.UTC(),
		a.guardian.PolicyDigest(), a.actionDigest, r, units})
	if err != nil || len(b) > proof.MaxEvidenceBytes {
		return nil, fmt.Errorf("synthetic proof binding exceeds encoding bounds")
	}
	return b, nil
}

// NewProofSettlement is trusted host wiring, not a worker callable constructor.
// The host pins the exact record, finding, independent verifier/check policy and
// block signing key out of band. It reserves using existing authority first and
// retains privileged handles itself. Construction writes nothing and deliberately
// permits reconstruction after expiry/revoke for historical retries or Release;
// fresh consumption rechecks current authority in the settlement transaction.
func (p *SyntheticPrincipal) NewProofSettlement(r SyntheticRequest, units int64, expect proof.Expectations) (*SyntheticProofSettlement, error) {
	b, err := p.ProofSettlementBinding(r, units)
	if err != nil {
		return nil, err
	}
	if expect.Finding.TenantID != p.authority.fixture.TenantID || expect.RecordID == "" ||
		expect.VerifierID == "" || expect.VerifierID == p.authority.fixture.Subject ||
		len(expect.SigningKey) != ed25519.PublicKeySize || len(expect.Checks) == 0 || len(expect.Checks) > proof.MaxItems ||
		!syntheticExactText(reflect.ValueOf(expect)) {
		return nil, fmt.Errorf("trusted synthetic proof expectations required")
	}
	encoded, err := json.Marshal(expect)
	if err != nil || len(encoded) > proof.MaxReceiptBytes {
		return nil, fmt.Errorf("synthetic proof expectations exceed bounds")
	}
	// Own all caller slices/maps. Arguments must not be concurrently mutated
	// during construction; later caller mutations cannot widen this capability.
	encoded, err = json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var request SyntheticRequest
	if err = json.Unmarshal(encoded, &request); err != nil {
		return nil, err
	}
	expect.Checks = append([]proof.CheckExpectation(nil), expect.Checks...)
	expect.SigningKey = append(ed25519.PublicKey(nil), expect.SigningKey...)
	return &SyntheticProofSettlement{p.authority, request, units, expect, sha256.Sum256(b)}, nil
}

// Settle consumes only the bound units and request. Invalid receipts cannot
// consume or release anything. As with legacy operations, a durable denial needs
// a new operation key for a fresh attempt. Receipt bytes are capped before hashing
// or decoding and must not be mutated concurrently with this call.
func (p *SyntheticProofSettlement) Settle(ctx context.Context, operationKey string, raw []byte) (SyntheticResult, error) {
	if p == nil || p.authority == nil {
		return SyntheticResult{}, fmt.Errorf("synthetic proof authority unavailable")
	}
	if len(raw) > proof.MaxReceiptBytes {
		return SyntheticResult{}, fmt.Errorf("synthetic proof receipt exceeds bounds")
	}
	if err := ctx.Err(); err != nil {
		return SyntheticResult{}, err
	}
	receipt, verifyErr := proof.VerifyOffline(raw, p.expect)
	receiptHash := sha256.Sum256(raw)
	receiptDigest := hex.EncodeToString(receiptHash[:])
	payload := struct {
		Version       string
		Request       SyntheticRequest
		Units         int64
		Binding       [32]byte
		Expectations  proof.Expectations
		ReceiptDigest string
	}{syntheticProofVersion, p.request, p.units, p.binding, p.expect, receiptDigest}
	a := p.authority
	return a.transact(ctx, a.fixture.Subject, "proof-settle", operationKey, payload, func(tx *sql.Tx, now time.Time) (SyntheticResult, error) {
		if verifyErr != nil {
			return syntheticDenied("synthetic receipt verification denied"), nil
		}
		r := receipt.Lifecycle.Input.Remediation
		if r.ID != p.request.Key || r.Actor != a.fixture.Subject || r.Digest != p.binding {
			return syntheticDenied("synthetic receipt scope mismatch"), nil
		}
		result, err := a.finishTx(ctx, tx, now, p.request, p.units, false)
		if err == nil && result.Outcome == execution.Allow {
			// Existing result/audit encoding persists these bounded hashes. The
			// transaction's RequestDigest commits the exact request, amount, trust
			// policy and receipt bytes; no raw task or receipt body is logged.
			result.Reason = "verified synthetic receipt sha256=" + receiptDigest + "; binding sha256=" + hex.EncodeToString(p.binding[:])
		}
		return result, err
	})
}

// Release explicitly cancels only this handle's reservation, using the existing
// release semantics even after revocation/expiry. It never asserts success and
// never requires a receipt. It does not restore a consumed approval.
func (p *SyntheticProofSettlement) Release(ctx context.Context, operationKey string) (SyntheticResult, error) {
	if p == nil || p.authority == nil {
		return SyntheticResult{}, fmt.Errorf("synthetic proof authority unavailable")
	}
	return (&SyntheticAgent{p.authority}).Release(ctx, operationKey, p.request)
}

// LocalProofPolicy is trusted host configuration, separate from the execution
// request and its claimed output. InputSHA256 pins the intended public fixture.
// VerifierID names host-owned deterministic code, not a remotely authenticated
// person. Do not allow a worker/model to choose this policy or the signing anchor.
type LocalProofPolicy struct {
	VerifierID  string
	InputSHA256 [32]byte
}

// Checks derives offline expectations from the trusted intended fixture digest,
// never from receipt claims. The caller separately pins record/finding/key.
func (p LocalProofPolicy) Checks() []proof.CheckExpectation {
	want := []byte(hex.EncodeToString(p.InputSHA256[:]) + "  fixture.txt\n")
	return []proof.CheckExpectation{
		{Name: "intended-fixture-sha256", ExpectedDigest: p.InputSHA256},
		{Name: "independent-output-sha256", ExpectedDigest: sha256.Sum256(want)},
	}
}

// CreateProof completes the RT-003 handoff through the existing Proof adapter.
// artifact must be the quarantined sha256.txt bytes returned by Manager; journal
// must be a closed snapshot of the host-owned execution.Journal for this run.
// It independently computes SHA-256 with Go (never the executed tool), checks
// the actual output and journal, and signs only after all checks pass. Neither
// Authority accounting, Finding state nor execution awaiting_review is changed.
// Retain the request, artifact, journal and returned measurement with the receipt.
func (h *LocalExecution) CreateProof(ctx context.Context, f model.Finding, anchor chain.Anchor, policy LocalProofPolicy, artifact, journal []byte) (*proof.Receipt, proof.EvidenceInput, error) {
	var empty proof.EvidenceInput
	if ctx == nil || h == nil || h.authority == nil || len(artifact) == 0 || len(artifact) > 128 || len(journal) == 0 || len(journal) > proof.MaxEvidenceBytes {
		return nil, empty, fmt.Errorf("bounded local proof inputs required")
	}
	if err := ctx.Err(); err != nil {
		return nil, empty, err
	}
	h.proofMu.Lock()
	defer h.proofMu.Unlock()
	req, err := h.ProofRequest(f)
	if err != nil {
		return nil, empty, err
	}
	if policy.VerifierID == h.authority.fixture.Subject || policy.VerifierID == h.authority.fixture.Principal || policy.VerifierID == h.authority.fixture.Reviewer || policy.InputSHA256 == [32]byte{} {
		return nil, empty, fmt.Errorf("independent local proof policy required")
	}
	// ProofRequest has already copied the completed result. The request is frozen
	// at handle construction. Copy supplied bytes before verification/signing.
	artifact = bytes.Clone(artifact)
	journal = bytes.Clone(journal)
	var observed execution.ExecutionResult
	if err := json.Unmarshal(req.Evidence[0].Data, &observed); err != nil {
		return nil, empty, fmt.Errorf("invalid local observation")
	}
	addEvidence := func(id, source string, data []byte) {
		req.Evidence = append(req.Evidence, proof.EvidenceInput{Reference: proof.EvidenceRef{
			ID: id, Finding: req.Remediation.Finding, Digest: sha256.Sum256(data), Kind: proof.Observation,
			Source: source, Provenance: "host-captured public fixture; exact bytes", CollectedAt: observed.StartedAt.Add(observed.Duration).Unix(),
		}, Data: data})
	}
	addEvidence(h.request.Key+"-artifact", "execution.Manager quarantine", artifact)
	addEvidence(h.request.Key+"-journal", "execution.Journal snapshot", journal)
	wantOutput := []byte(hex.EncodeToString(policy.InputSHA256[:]) + "  fixture.txt\n")
	checks := policy.Checks()
	var measurement proof.EvidenceInput
	verifier := proof.TrustedVerifier{ID: policy.VerifierID, Checks: checks}
	verifier.Verify = func(ctx context.Context, in proof.LifecycleInput, inputDigest [32]byte) (proof.VerificationResult, error) {
		if err := ctx.Err(); err != nil {
			return proof.VerificationResult{}, err
		}
		// The adapter has validated all request hashes. Also pin the full action
		// and ordered evidence to this exact completed handle, never a lookalike.
		if in.Remediation != req.Remediation || len(in.Evidence) != len(req.Evidence) {
			return proof.VerificationResult{}, fmt.Errorf("local proof scope mismatch")
		}
		for i := range in.Evidence {
			if in.Evidence[i] != req.Evidence[i].Reference {
				return proof.VerificationResult{}, fmt.Errorf("local proof evidence mismatch")
			}
		}
		if err := h.verifyLocalOutput(observed, artifact, journal, wantOutput); err != nil {
			return proof.VerificationResult{}, err
		}
		actualInput := sha256.Sum256(h.request.Task.Inputs["fixture.txt"])
		actualOutput := sha256.Sum256(artifact)
		if actualInput != policy.InputSHA256 || actualOutput != checks[1].ExpectedDigest {
			return proof.VerificationResult{}, fmt.Errorf("independent local measurement mismatch")
		}
		verifiedAt := time.Now().UTC()
		if verifiedAt.Before(observed.StartedAt.Add(observed.Duration)) {
			return proof.VerificationResult{}, fmt.Errorf("verification precedes completion")
		}
		data, err := json.Marshal(struct {
			Method                                                                              string
			InputDigest, ActionDigest, ResultDigest, JournalDigest, FixtureDigest, OutputDigest [32]byte
			StartedAt, CompletedAt, VerifiedAt                                                  time.Time
		}{"go-crypto-sha256-and-execution-journal-v1", inputDigest, req.Remediation.Digest,
			req.Evidence[0].Reference.Digest, sha256.Sum256(journal), actualInput, actualOutput,
			observed.StartedAt, observed.StartedAt.Add(observed.Duration), verifiedAt})
		if err != nil {
			return proof.VerificationResult{}, err
		}
		measurement = proof.EvidenceInput{Reference: proof.EvidenceRef{ID: h.request.Key + "-independent-verification", Finding: in.Finding,
			Digest: sha256.Sum256(data), Kind: proof.Observation, Source: "go:crypto/sha256",
			Provenance: "deterministic recomputation; closed host journal; no tool re-execution", CollectedAt: verifiedAt.Unix()}, Data: data}
		return proof.VerificationResult{InputDigest: inputDigest, Evidence: measurement, Checks: []proof.CheckReceipt{
			{Name: checks[0].Name, ExpectedDigest: checks[0].ExpectedDigest, ActualDigest: actualInput, Passed: true},
			{Name: checks[1].Name, ExpectedDigest: checks[1].ExpectedDigest, ActualDigest: actualOutput, Passed: true},
		}}, nil
	}
	a, err := proof.New(anchor, verifier)
	if err != nil {
		return nil, empty, err
	}
	// SaintChain record IDs are not a compare-and-swap API. Never append a
	// second lifecycle with a fresh verification time under this action ID.
	// After success callers retain/export the original lifecycle; no re-execution.
	if _, found, err := anchor.LookupHash(req.RecordID); err != nil {
		return nil, empty, fmt.Errorf("local proof anchor lookup failed")
	} else if found {
		return nil, empty, fmt.Errorf("local proof already anchored; retain original receipt")
	}
	receipt, err := a.Create(ctx, req)
	if err != nil {
		return nil, empty, err
	}
	return receipt, measurement, nil
}

// verifyLocalOutput checks measured bytes and a closed, ordered journal. The
// host journal is provenance, not independent cryptographic attestation of the
// host. Output correctness comes from a different SHA-256 implementation.
func (h *LocalExecution) verifyLocalOutput(r execution.ExecutionResult, artifact, journal, expected []byte) error {
	bad := func() error { return fmt.Errorf("local output or execution journal mismatch") }
	t := h.request.Task
	if r.TaskID != t.TaskID || r.TenantID != t.TenantID || r.Status != "awaiting_review" || r.Evaluation != "checks_passed_review_required" || r.Approval != "pending" ||
		r.Error != "" || r.CleanupError != "" || r.StartedAt.IsZero() || r.Duration < 0 || r.Environment.ID == "" || r.Environment.Backend != t.Backend || r.Environment.Image != t.Image ||
		len(r.Commands) != 1 || len(r.Validation) != 1 || len(r.Artifacts) != 1 || !bytes.Equal(artifact, expected) {
		return bad()
	}
	for _, c := range []execution.CommandResult{r.Commands[0], r.Validation[0].CommandResult} {
		if c.ExitCode != 0 || c.Truncated || c.Stderr != "" || c.Duration < 0 || c.Stdout != string(expected) {
			return bad()
		}
	}
	sum := sha256.Sum256(artifact)
	if !r.Validation[0].Passed || r.Validation[0].Name != "fixture-readback" || r.Artifacts[0].Name != "sha256.txt" || r.Artifacts[0].Size != len(artifact) || r.Artifacts[0].SHA256 != hex.EncodeToString(sum[:]) {
		return bad()
	}
	// No missing/duplicate/reordered/extra events can be treated as a successful
	// run. This is the existing Manager's fixed-tool lifecycle, not a new journal.
	kinds := []string{"authority.local_dispatch", "policy.decided", "task.created", "environment.created", "environment.started", "worker.started", "policy.decided", "command.started", "command.completed", "validation.started", "policy.decided", "command.started", "command.completed", "artifact.created", "evaluation.completed", "environment.destroyed", "task.completed"}
	lines := bytes.Split(bytes.TrimSuffix(journal, []byte("\n")), []byte("\n"))
	if len(lines) != len(kinds) {
		return bad()
	}
	var previous time.Time
	for i, line := range lines {
		var event struct {
			Type     string          `json:"type"`
			TaskID   string          `json:"task_id"`
			TenantID int64           `json:"tenant_id"`
			At       time.Time       `json:"at"`
			Data     json.RawMessage `json:"data"`
		}
		if json.Unmarshal(line, &event) != nil {
			return bad()
		}
		canonical, _ := json.Marshal(event)
		if !bytes.Equal(line, canonical) || event.Type != kinds[i] || event.TaskID != t.TaskID || event.TenantID != t.TenantID || event.At.IsZero() || event.At.Before(previous) {
			return bad()
		}
		previous = event.At
		if event.At.After(time.Now().UTC()) || (i == 0 && (event.At.After(r.StartedAt) || r.StartedAt.Sub(event.At) > time.Duration(t.Limits.TimeoutSeconds)*time.Second)) || (i > 0 && event.At.Before(r.StartedAt)) {
			return bad()
		}
		var want any
		switch i {
		case 0:
			h.mu.Lock()
			want = h.decision
			h.mu.Unlock()
		case 1:
			want = h.authority.guardian.Admit(t)
		case 2:
			var created struct {
				InputHashes map[string]string `json:"input_hashes"`
			}
			if json.Unmarshal(event.Data, &created) != nil || len(created.InputHashes) != 1 {
				return bad()
			}
			input := sha256.Sum256(t.Inputs["fixture.txt"])
			if created.InputHashes["fixture.txt"] != hex.EncodeToString(input[:]) {
				return bad()
			}
		case 3, 4, 15:
			want = r.Environment
		case 5:
			want = map[string]string{"worker_id": t.WorkerID}
		case 6, 10:
			kind := "execute"
			if i == 10 {
				kind = "validate"
			}
			want = h.authority.guardian.Decide(execution.ActionRequest{TenantID: t.TenantID, TaskID: t.TaskID, Kind: kind, Target: r.Environment.ID, Command: t.Command})
		case 7, 11:
			kind := "execute"
			if i == 11 {
				kind = "validate"
			}
			want = map[string]any{"kind": kind, "command": t.Command}
		case 8:
			want = r.Commands[0]
		case 9:
			if string(event.Data) != "null" {
				return bad()
			}
		case 12:
			want = r.Validation[0].CommandResult
		case 13:
			want = r.Artifacts[0]
		case 14:
			want = map[string]string{"evaluation": r.Evaluation, "approval": r.Approval}
		case 16:
			want = r
			if event.At.Before(r.StartedAt.Add(r.Duration)) {
				return bad()
			}
		}
		if want != nil {
			encoded, err := json.Marshal(want)
			if err != nil || !bytes.Equal(event.Data, encoded) {
				return bad()
			}
		}
	}
	return nil
}
