package proof

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	sc "github.com/saintzeroday/zds-core/internal/ledger/chain"
	scrypto "github.com/saintzeroday/zds-core/internal/ledger/crypto"
	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/model"
)

func fixture(t *testing.T) (Request, TrustedVerifier) {
	t.Helper()
	f := model.Finding{ID: 7, TenantID: 2, AssetID: 3, Scanner: "synthetic", Title: "fixture", State: model.StateInRemediation}
	f.FingerprintHash = model.Fingerprint(f.Scanner, f.AssetID, "fixture", "7")
	b, err := BindFinding(f)
	if err != nil {
		t.Fatal(err)
	}
	e := EvidenceInput{Reference: EvidenceRef{ID: "before", Finding: b, Digest: chain.Hash([]byte("before")), Kind: Observation, Source: "fixture:before", Provenance: "synthetic collector v1", CollectedAt: 1}, Data: []byte("before")}
	r := Request{RecordID: "proof:fixture", Finding: f, Evidence: []EvidenceInput{e}, Remediation: RemediationRef{ID: "repair:fixture:attempt:1", Actor: "remediator", Kind: ToolAction, Finding: b, Digest: chain.Hash([]byte("action"))}, RemediationData: []byte("action")}
	v := TrustedVerifier{ID: "independent-checker", Checks: []CheckExpectation{{Name: "measurement", ExpectedDigest: chain.Hash([]byte("after"))}}}
	v.Verify = func(_ context.Context, in LifecycleInput, h [32]byte) (VerificationResult, error) {
		// Synthetic independent measurement, not an input success assertion.
		after := EvidenceInput{Reference: EvidenceRef{ID: "after", Finding: in.Finding, Digest: chain.Hash([]byte("after")), Kind: Observation, Source: "fixture:after", Provenance: "synthetic independent checker v1", CollectedAt: 2}, Data: []byte("after")}
		return VerificationResult{InputDigest: h, Checks: []CheckReceipt{{Name: "measurement", ExpectedDigest: chain.Hash([]byte("after")), ActualDigest: chain.Hash(after.Data), Passed: true}}, Evidence: after}, nil
	}
	return r, v
}

func openAnchor(t *testing.T, dir string) chain.Anchor {
	t.Helper()
	a, err := chain.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func closeAnchor(t *testing.T, a chain.Anchor) {
	t.Helper()
	if err := a.(interface{ Close() error }).Close(); err != nil {
		t.Fatal(err)
	}
}
func adapter(t *testing.T, a chain.Anchor, v TrustedVerifier) *Adapter {
	t.Helper()
	p, err := New(a, v)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func encode(t *testing.T, r *Receipt) []byte {
	t.Helper()
	b, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func expect(t *testing.T, r Request, v TrustedVerifier, p *Receipt) Expectations {
	t.Helper()
	b, err := BindFinding(r.Finding)
	if err != nil {
		t.Fatal(err)
	}
	// Tests trust the key from their own freshly created local fixture ledger,
	// before handing bytes to the untrusted portable import side.
	return Expectations{RecordID: r.RecordID, Finding: b, VerifierID: v.ID, Checks: append([]CheckExpectation(nil), v.Checks...), SigningKey: append(ed25519.PublicKey(nil), p.Anchor.Block.SignerPubKey[:]...)}
}

func TestLifecycleEndToEndReopen(t *testing.T) {
	r, v := fixture(t)
	dir := t.TempDir()
	a := openAnchor(t, dir)
	p, err := adapter(t, a, v).Create(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	want := expect(t, r, v, p)
	raw := encode(t, p)
	closeAnchor(t, a)
	got, err := VerifyOffline(raw, want)
	if err != nil {
		t.Fatal(err)
	}
	if got.Lifecycle.State != model.StateRemediated {
		t.Fatal("missing verified state")
	}
	if r.Finding.State != model.StateInRemediation {
		t.Fatal("mutated finding")
	}
	a = openAnchor(t, dir)
	defer closeAnchor(t, a)
	p2, err := adapter(t, a, v).Export(got.Lifecycle)
	if err != nil {
		t.Fatal(err)
	}
	if string(encode(t, p2)) != string(raw) {
		t.Fatal("reopen receipt changed")
	}
	if _, err := VerifyOffline(encode(t, p2), want); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleInputRejections(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Request)
	}{
		{"tenant", func(r *Request) { r.Finding.TenantID = 0 }},
		{"finding", func(r *Request) { r.Finding.ID = 0 }},
		{"asset", func(r *Request) { r.Finding.AssetID = 0 }},
		{"fingerprint", func(r *Request) { r.Finding.FingerprintHash = "" }},
		{"unrelated finding", func(r *Request) { r.Finding.ID++ }},
		{"changed finding content", func(r *Request) { r.Finding.Title = "changed" }},
		{"invalid utf8", func(r *Request) { r.Finding.Title = "\xff" }},
		{"unsupported finding state", func(r *Request) { r.Finding.State = model.StateRiskAccepted }},
		{"no evidence", func(r *Request) { r.Evidence = nil }},
		{"missing bytes", func(r *Request) { r.Evidence[0].Data = nil }},
		{"tampered bytes", func(r *Request) { r.Evidence[0].Data = []byte("other") }},
		{"zero hash", func(r *Request) { r.Evidence[0].Reference.Digest = [32]byte{} }},
		{"wrong evidence scope", func(r *Request) { r.Evidence[0].Reference.Finding.TenantID++ }},
		{"missing provenance", func(r *Request) { r.Evidence[0].Reference.Provenance = "" }},
		{"unknown source kind", func(r *Request) { r.Evidence[0].Reference.Kind = "unknown" }},
		{"duplicate evidence", func(r *Request) { r.Evidence = append(r.Evidence, r.Evidence[0]) }},
		{"too much evidence", func(r *Request) { r.Evidence = make([]EvidenceInput, MaxItems+1) }},
		{"oversized bytes", func(r *Request) { r.Evidence[0].Data = make([]byte, MaxEvidenceBytes+1) }},
		{"no remediation", func(r *Request) { r.Remediation = RemediationRef{} }},
		{"no remediation bytes", func(r *Request) { r.RemediationData = nil }},
		{"tampered remediation bytes", func(r *Request) { r.RemediationData = []byte("other") }},
		{"wrong remediation scope", func(r *Request) { r.Remediation.Finding.AssetID++ }},
		{"proposal only", func(r *Request) { r.Remediation.Kind = Proposal }},
		{"self report", func(r *Request) { r.Remediation.Actor = "independent-checker" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, v := fixture(t)
			tc.mutate(&r)
			a := openAnchor(t, t.TempDir())
			defer closeAnchor(t, a)
			called := false
			v.Verify = func(context.Context, LifecycleInput, [32]byte) (VerificationResult, error) {
				called = true
				return VerificationResult{}, nil
			}
			p, err := adapter(t, a, v).Create(context.Background(), r)
			if err == nil || p != nil || called {
				t.Fatalf("invalid request crossed boundary: receipt=%v err=%v callback=%v", p, err, called)
			}
			_, found, err := a.LookupHash(r.RecordID)
			if err != nil || found {
				t.Fatal("invalid input anchored")
			}
		})
	}
}

func TestLifecycleVerificationRejections(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*VerificationResult)
	}{
		{"zero", func(r *VerificationResult) { *r = VerificationResult{} }},
		{"no checks", func(r *VerificationResult) { r.Checks = nil }},
		{"extra checks", func(r *VerificationResult) { r.Checks = append(r.Checks, r.Checks[0]) }},
		{"failed check", func(r *VerificationResult) { r.Checks[0].Passed = false }},
		{"wrong check", func(r *VerificationResult) { r.Checks[0].Name = "another" }},
		{"wrong expected", func(r *VerificationResult) { r.Checks[0].ExpectedDigest = chain.Hash([]byte("wrong")) }},
		{"wrong actual", func(r *VerificationResult) { r.Checks[0].ActualDigest = chain.Hash([]byte("wrong")) }},
		{"wrong input", func(r *VerificationResult) { r.InputDigest = chain.Hash([]byte("wrong")) }},
		{"missing measurement", func(r *VerificationResult) { r.Evidence.Data = nil }},
		{"tampered measurement", func(r *VerificationResult) { r.Evidence.Data = []byte("wrong") }},
		{"reused evidence ID", func(r *VerificationResult) { r.Evidence.Reference.ID = "before" }},
		{"assertion", func(r *VerificationResult) { r.Evidence.Reference.Kind = HumanAssertion }},
		{"inference", func(r *VerificationResult) { r.Evidence.Reference.Kind = Inference }},
		{"wrong measurement scope", func(r *VerificationResult) { r.Evidence.Reference.Finding.FindingID++ }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, v := fixture(t)
			base := v.Verify
			v.Verify = func(ctx context.Context, in LifecycleInput, h [32]byte) (VerificationResult, error) {
				out, err := base(ctx, in, h)
				tc.mutate(&out)
				return out, err
			}
			a := openAnchor(t, t.TempDir())
			defer closeAnchor(t, a)
			p, err := adapter(t, a, v).Create(context.Background(), r)
			if err == nil || p != nil {
				t.Fatal("invalid verification accepted")
			}
			_, found, err := a.LookupHash(r.RecordID)
			if err != nil || found {
				t.Fatal("failed verification anchored")
			}
		})
	}
}

func TestLifecycleOfflineTampering(t *testing.T) {
	r, v := fixture(t)
	a := openAnchor(t, t.TempDir())
	defer closeAnchor(t, a)
	p, err := adapter(t, a, v).Create(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	want := expect(t, r, v, p)
	raw := encode(t, p)
	cases := []struct {
		name   string
		mutate func(*Receipt)
	}{
		{"lifecycle content", func(p *Receipt) { p.Lifecycle.Input.Evidence[0].Provenance = "changed" }},
		{"finding content hash", func(p *Receipt) { p.Lifecycle.Input.Finding.Digest[0] ^= 1 }},
		{"record", func(p *Receipt) { p.Lifecycle.Input.RecordID = "proof:other" }},
		{"tenant", func(p *Receipt) { p.Lifecycle.Input.Finding.TenantID++ }},
		{"finding", func(p *Receipt) { p.Lifecycle.Input.Finding.FindingID++ }},
		{"asset", func(p *Receipt) { p.Lifecycle.Input.Finding.AssetID++ }},
		{"verification missing", func(p *Receipt) { p.Lifecycle.Verification = VerificationReceipt{} }},
		{"verification failed", func(p *Receipt) { p.Lifecycle.Verification.Checks[0].Passed = false }},
		{"block record", func(p *Receipt) { p.Anchor.Block.Entries[0].RecordID = "proof:other" }},
		{"block tenant", func(p *Receipt) { p.Anchor.Block.Entries[0].OrgID = "999" }},
		{"block type", func(p *Receipt) { p.Anchor.Block.Entries[0].RecordType = chain.RecordAudit }},
		{"block content", func(p *Receipt) { p.Anchor.Block.Entries[0].ContentHash[0] ^= 1 }},
		{"block hash", func(p *Receipt) { p.Anchor.Block.BlockHash[0] ^= 1 }},
		{"signature", func(p *Receipt) { p.Anchor.Block.Signature[0] ^= 1 }},
		{"leaf", func(p *Receipt) { p.Anchor.Inclusion.LeafHash[0] ^= 1 }},
		{"root", func(p *Receipt) { p.Anchor.Inclusion.Root[0] ^= 1 }},
		{"missing positions", func(p *Receipt) { p.Anchor.Inclusion.Siblings = [][32]byte{{1}} }},
		{"extra positions", func(p *Receipt) { p.Anchor.Inclusion.Positions = []bool{true} }},
		{"count zero", func(p *Receipt) { p.Anchor.Block.EntryCount = 0 }},
		{"count overflow", func(p *Receipt) { p.Anchor.Block.EntryCount = ^uint32(0) }},
		{"index out of range", func(p *Receipt) { p.Anchor.EntryIndex = 1 }},
		{"index overflow", func(p *Receipt) { p.Anchor.EntryIndex = ^uint32(0) }},
		{"missing entries", func(p *Receipt) { p.Anchor.Block.Entries = nil }},
		{"forged self signing", func(p *Receipt) {
			km := scrypto.NewKeyManager()
			b := p.Anchor.Block
			p.Anchor.Block = *sc.SealBlock(b.Height, [32]byte(b.PrevBlockHash), b.Entries, km)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var x Receipt
			if err := json.Unmarshal(raw, &x); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&x)
			b, err := json.Marshal(x)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := VerifyOffline(b, want); err == nil || got != nil {
				t.Fatal("tampered receipt accepted")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Expectations)
	}{
		{"unknown key", func(e *Expectations) { e.SigningKey = make([]byte, 32) }},
		{"missing key", func(e *Expectations) { e.SigningKey = nil }},
		{"wrong tenant", func(e *Expectations) { e.Finding.TenantID++ }},
		{"wrong finding", func(e *Expectations) { e.Finding.FindingID++ }},
		{"wrong asset", func(e *Expectations) { e.Finding.AssetID++ }},
		{"wrong record", func(e *Expectations) { e.RecordID = "proof:other" }},
		{"wrong verifier", func(e *Expectations) { e.VerifierID = "unknown" }},
		{"no trusted checks", func(e *Expectations) { e.Checks = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := want
			tc.mutate(&e)
			if _, err := VerifyOffline(raw, e); err == nil {
				t.Fatal("wrong expectation accepted")
			}
		})
	}
	for _, bad := range [][]byte{nil, []byte("{}"), append(raw, '\n'), []byte(strings.Replace(string(raw), `"state":`, `"state":"remediated","state":`, 1)), []byte(strings.Replace(string(raw), `"state":`, `"State":`, 1)), make([]byte, MaxReceiptBytes+1)} {
		if _, err := VerifyOffline(bad, want); err == nil {
			t.Fatal("noncanonical input accepted")
		}
	}
}

type faultyAnchor struct {
	chain.ProofExporter
	disabled  bool
	appendErr bool
	lookupErr bool
	missing   bool
	exportErr bool
}

func (a faultyAnchor) Enabled() bool { return !a.disabled }
func (a faultyAnchor) Append(id string, rt chain.RecordType, h [32]byte, org string, ts int64) error {
	if a.appendErr {
		return errors.New("synthetic failure")
	}
	return a.ProofExporter.Append(id, rt, h, org, ts)
}
func (a faultyAnchor) LookupHash(id string) ([32]byte, bool, error) {
	if a.lookupErr {
		return [32]byte{}, false, errors.New("synthetic failure")
	}
	if a.missing {
		return [32]byte{}, false, nil
	}
	return a.ProofExporter.LookupHash(id)
}
func (a faultyAnchor) ExportProof(id string) (*chain.PortableProof, error) {
	if a.exportErr {
		return nil, errors.New("synthetic failure")
	}
	return a.ProofExporter.ExportProof(id)
}

func TestLifecycleAnchorFailures(t *testing.T) {
	r, v := fixture(t)
	if _, err := New(nil, v); err == nil {
		t.Fatal("nil anchor accepted")
	}
	if _, err := New(chain.Default, v); err == nil {
		t.Fatal("noop anchor accepted")
	}
	for _, tc := range []struct {
		name string
		a    faultyAnchor
	}{
		{"disabled", faultyAnchor{disabled: true}}, {"append", faultyAnchor{appendErr: true}}, {"lookup", faultyAnchor{lookupErr: true}}, {"missing", faultyAnchor{missing: true}}, {"export", faultyAnchor{exportErr: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := openAnchor(t, t.TempDir())
			defer closeAnchor(t, a)
			f := tc.a
			f.ProofExporter = a.(chain.ProofExporter)
			p, err := New(f, v)
			if f.disabled {
				if err == nil {
					t.Fatal("disabled accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if receipt, err := p.Create(context.Background(), r); err == nil || receipt != nil {
				t.Fatal("anchor failure accepted")
			}
		})
	}
	a := openAnchor(t, t.TempDir())
	p := adapter(t, a, v)
	_, err := p.Export(Lifecycle{})
	if err == nil {
		t.Fatal("empty export accepted")
	}
	closeAnchor(t, a)
	if _, err := p.Create(context.Background(), r); err == nil {
		t.Fatal("closed anchor accepted")
	}
}

func TestLifecycleConcurrentAndCallbackIsolation(t *testing.T) {
	r, v := fixture(t)
	base := v.Verify
	v.Verify = func(ctx context.Context, in LifecycleInput, h [32]byte) (VerificationResult, error) {
		out, err := base(ctx, in, h)
		in.Evidence[0].Provenance = "mutated by callback"
		return out, err
	}
	a := openAnchor(t, t.TempDir())
	defer closeAnchor(t, a)
	p := adapter(t, a, v)
	// Constructor copies trusted expectations.
	v.Checks[0].Name = "changed outside"
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := r
			req.RecordID = fmt.Sprintf("proof:concurrent:%d", i)
			receipt, err := p.Create(context.Background(), req)
			if err != nil {
				t.Error(err)
				return
			}
			if receipt.Lifecycle.Input.Evidence[0].Provenance != r.Evidence[0].Reference.Provenance {
				t.Error("callback mutated signed input")
			}
			if _, err := p.Export(receipt.Lifecycle); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
}

func TestLifecycleVerifierConfigurationAndErrors(t *testing.T) {
	r, v := fixture(t)
	a := openAnchor(t, t.TempDir())
	defer closeAnchor(t, a)
	for _, bad := range []TrustedVerifier{{}, {ID: v.ID, Checks: v.Checks}, {ID: v.ID, Verify: v.Verify}, {ID: v.ID, Checks: append(v.Checks, v.Checks[0]), Verify: v.Verify}} {
		if _, err := New(a, bad); err == nil {
			t.Fatal("invalid trusted configuration accepted")
		}
	}
	v.Verify = func(context.Context, LifecycleInput, [32]byte) (VerificationResult, error) {
		return VerificationResult{}, errors.New("untrusted provider error body")
	}
	if _, err := adapter(t, a, v).Create(context.Background(), r); err == nil || strings.Contains(err.Error(), "provider") {
		t.Fatal("verifier error not safely rejected")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := adapter(t, a, v).Create(ctx, r); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestLifecycleEvidenceSet(t *testing.T) {
	req, v := fixture(t)
	a := openAnchor(t, t.TempDir())
	defer closeAnchor(t, a)
	receipt, err := adapter(t, a, v).Create(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	measurement, err := v.Verify(context.Background(), receipt.Lifecycle.Input, receipt.Lifecycle.Verification.InputDigest)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEvidenceSet(receipt, req.RemediationData, req.Evidence, measurement.Evidence); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"nil-receipt", "missing-action", "changed-action", "missing-evidence", "extra-evidence", "changed-result", "rehash-result", "missing-verification", "changed-verification", "rehash-verification"} {
		t.Run(kind, func(t *testing.T) {
			r := receipt
			action := append([]byte(nil), req.RemediationData...)
			es := append([]EvidenceInput(nil), req.Evidence...)
			ev := measurement.Evidence
			switch kind {
			case "nil-receipt":
				r = nil
			case "missing-action":
				action = nil
			case "changed-action":
				action[0] ^= 1
			case "missing-evidence":
				es = nil
			case "extra-evidence":
				es = append(es, es[0])
			case "changed-result", "rehash-result":
				es[0].Data = []byte("different actual result")
				if kind == "rehash-result" {
					es[0].Reference.Digest = chain.Hash(es[0].Data)
				}
			case "missing-verification":
				ev = EvidenceInput{}
			case "changed-verification", "rehash-verification":
				ev.Data = []byte("different measured outcome")
				if kind == "rehash-verification" {
					ev.Reference.Digest = chain.Hash(ev.Data)
				}
			}
			if VerifyEvidenceSet(r, action, es, ev) == nil {
				t.Fatal("invalid sidecar accepted")
			}
		})
	}
}
