package assessment

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/offline"
	"github.com/saintzeroday/zds-core/pkg/proof"
)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return pub, priv
}
func policy(t *testing.T, a, b Snapshot, pub ed25519.PublicKey) Expectations {
	t.Helper()
	return Expectations{TenantID: a.TenantID, Source: a.Source, BaselineID: snapshotID(t, a), SnapshotID: snapshotID(t, b), BundleKey: pub}
}
func seal(t *testing.T, a Snapshot, b *Snapshot, r []byte, k ed25519.PrivateKey, e Expectations) *Artifact {
	t.Helper()
	art, err := Seal(a, b, r, k, e)
	if err != nil {
		t.Fatal(err)
	}
	return art
}
func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

// This fixture invokes the actual existing independent-verifier callback and
// embedded signed ledger. No assessment production function can mint receipts.
func receiptFixture(t *testing.T, s Snapshot, edit func(*proof.EvidenceInput)) ([]byte, proof.Expectations) {
	t.Helper()
	ev, err := SnapshotEvidence(s, 1)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(&ev)
	}
	binding := ev.Reference.Finding
	f := s.Findings[0]
	for _, candidate := range s.Findings {
		if candidate.ID == 1 {
			f = candidate
		}
	}
	checks := []proof.CheckExpectation{{Name: "independent-fixture", ExpectedDigest: chain.Hash([]byte("independent measurement"))}}
	v := proof.TrustedVerifier{ID: "trusted-independent-fixture", Checks: checks, Verify: func(_ context.Context, in proof.LifecycleInput, h [32]byte) (proof.VerificationResult, error) {
		data := []byte("independent measurement")
		return proof.VerificationResult{InputDigest: h, Checks: []proof.CheckReceipt{{Name: checks[0].Name, ExpectedDigest: checks[0].ExpectedDigest, ActualDigest: chain.Hash(data), Passed: true}}, Evidence: proof.EvidenceInput{Data: data, Reference: proof.EvidenceRef{ID: "independent-after", Finding: in.Finding, Digest: chain.Hash(data), Kind: proof.Observation, Source: "independent-fixture", Provenance: "synthetic checker v1", CollectedAt: s.ObservedAt + 1}}}, nil
	}}
	anchor, err := chain.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := anchor.(interface{ Close() error }).Close(); e != nil {
			t.Error(e)
		}
	})
	adapter, err := proof.New(anchor, v)
	if err != nil {
		t.Fatal(err)
	}
	action := []byte("synthetic action record only")
	r, err := adapter.Create(context.Background(), proof.Request{RecordID: "proof:assessment-fixture", Finding: f, Evidence: []proof.EvidenceInput{ev}, Remediation: proof.RemediationRef{ID: "fixture-action", Actor: "fixture-actor", Kind: proof.ToolAction, Finding: binding, Digest: chain.Hash(action)}, RemediationData: action})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proof.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	// Pin from our own newly-created fixture ledger, before untrusted import.
	expect := proof.Expectations{RecordID: "proof:assessment-fixture", Finding: binding, VerifierID: v.ID, Checks: checks, SigningKey: append(ed25519.PublicKey(nil), r.Anchor.Block.SignerPubKey[:]...)}
	if _, err := proof.VerifyOffline(raw, expect); err != nil {
		t.Fatal(err)
	}
	return raw, expect
}

func TestArtifactBaselineDriftAndCanonicalOfflineInterop(t *testing.T) {
	pub, key := keys(t)
	a := fixture()
	b := later()
	b.Findings[1].Severity = "high"
	for _, withDrift := range []bool{false, true} {
		t.Run(map[bool]string{false: "baseline", true: "drift"}[withDrift], func(t *testing.T) {
			current := a
			var next *Snapshot
			if withDrift {
				current = b
				next = &b
			}
			expect := policy(t, a, current, pub)
			art := seal(t, a, next, nil, key, expect)
			again := seal(t, a, next, nil, key, expect)
			if !bytes.Equal(art.Bytes(), again.Bytes()) || art.ID() != again.ID() || art.ReceiptBound() {
				t.Fatal("unstable or promoted observation")
			}
			var env envelope
			if err := json.Unmarshal(art.Bytes(), &env); err != nil {
				t.Fatal(err)
			}
			m, err := offline.VerifyBundle(env.Bundle, pub)
			if err != nil {
				t.Fatal(err)
			}
			// Canonical path-only VerifyItem is exercised against disposable files to
			// prove hash interoperability. Production verification never extracts files.
			for i, p := range env.Members {
				path := filepath.Join(t.TempDir(), "payload")
				if err := os.WriteFile(path, p.Data, 0600); err != nil {
					t.Fatal(err)
				}
				if err := offline.VerifyItem(path, m.Contents[i].SHA256); err != nil {
					t.Fatal(err)
				}
			}
			raw := art.Bytes()
			raw[0] = 'x'
			if art.Bytes()[0] != '{' {
				t.Fatal("bytes alias artifact")
			}
			original := art.Bytes()
			verified, err := Verify(original, expect)
			if err != nil {
				t.Fatal(err)
			}
			original[0] = 'x'
			if verified.Bytes()[0] != '{' {
				t.Fatal("verify retained mutable input")
			}
			a.Scope[0], a.Scope[1] = a.Scope[1], a.Scope[0]
			a.Assets[0], a.Assets[1] = a.Assets[1], a.Assets[0]
			a.Findings[0], a.Findings[1] = a.Findings[1], a.Findings[0]
			reordered := seal(t, a, next, nil, key, expect)
			if reordered.ID() != art.ID() {
				t.Fatal("list order changed artifact")
			}
		})
	}
}

func TestArtifactProofBindingAndSubmission(t *testing.T) {
	pub, key := keys(t)
	s := fixture()
	raw, pe := receiptFixture(t, s, nil)
	expect := policy(t, s, s, pub)
	expect.Receipt = &pe
	art := seal(t, s, nil, raw, key, expect)
	if !art.ReceiptBound() {
		t.Fatal("missing bound receipt")
	}
	sink := &fixtureSink{data: map[string][]byte{}}
	result, err := Submit(context.Background(), art.Bytes(), expect, sink.receive)
	if err != nil || !result.Acknowledged || result.ID != art.ID() {
		t.Fatalf("%+v %v", result, err)
	}
	again, err := Submit(context.Background(), art.Bytes(), expect, sink.receive)
	if err != nil || again != result || len(sink.data) != 1 {
		t.Fatal("retry not idempotent", err)
	}
	// The caller's observation remains open despite the existing receipt's
	// verified-remediation lifecycle statement.
	if s.Findings[0].State != "open" {
		t.Fatal("mutated finding")
	}
}

func TestAuthenticUnrelatedReceiptsRejected(t *testing.T) {
	pub, key := keys(t)
	s := fixture()
	cases := []struct {
		name string
		edit func(*proof.EvidenceInput)
	}{
		{"unrelated evidence bytes", func(e *proof.EvidenceInput) {
			e.Data = []byte("other assessment")
			e.Reference.Digest = chain.Hash(e.Data)
		}},
		{"different evidence id", func(e *proof.EvidenceInput) { e.Reference.ID = "unrelated" }},
		{"source", func(e *proof.EvidenceInput) { e.Reference.Source = "other" }},
		{"provenance", func(e *proof.EvidenceInput) { e.Reference.Provenance = "other" }},
		{"time", func(e *proof.EvidenceInput) { e.Reference.CollectedAt++ }},
		{"self reported kind", func(e *proof.EvidenceInput) { e.Reference.Kind = proof.HumanAssertion }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, pe := receiptFixture(t, s, tc.edit)
			expect := policy(t, s, s, pub)
			expect.Receipt = &pe
			// The canonical verifier accepts this authentic receipt; assessment must not.
			if _, e := proof.VerifyOffline(raw, pe); e != nil {
				t.Fatal(e)
			}
			if _, e := Seal(s, nil, raw, key, expect); e == nil {
				t.Fatal("unrelated receipt accepted")
			}
		})
	}
	raw, pe := receiptFixture(t, s, nil)
	changed := fixture()
	changed.Findings[0].Title = "other"
	expect := policy(t, changed, changed, pub)
	expect.Receipt = &pe
	if _, e := Seal(changed, nil, raw, key, expect); e == nil {
		t.Fatal("changed finding bound")
	}
	missing := fixture()
	missing.Findings = missing.Findings[1:]
	expect = policy(t, missing, missing, pub)
	expect.Receipt = &pe
	if _, e := Seal(missing, nil, raw, key, expect); e == nil {
		t.Fatal("absent finding bound")
	}
}

// mutateArtifact can re-sign a malicious manifest with the trusted test key.
// This ensures semantic checks hold even with an authentic but malformed bundle.
func mutateArtifact(t *testing.T, raw []byte, key ed25519.PrivateKey, change func(*envelope, *offline.BundleManifest), resign bool) []byte {
	t.Helper()
	var e envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	var m offline.BundleManifest
	if err := json.Unmarshal(e.Bundle.Manifest, &m); err != nil {
		t.Fatal(err)
	}
	change(&e, &m)
	if resign {
		signed, err := offline.SignBundle(m, key)
		if err != nil {
			t.Fatal(err)
		}
		e.Bundle = *signed
	}
	return marshal(t, e)
}
func rehash(e *envelope, m *offline.BundleManifest) {
	m.TotalSize = 0
	for i := range m.Contents {
		if i < len(e.Members) {
			m.Contents[i].Size = int64(len(e.Members[i].Data))
			m.Contents[i].SHA256 = hash(e.Members[i].Data)
		}
		m.TotalSize += m.Contents[i].Size
	}
}

func TestArtifactIntegrityAndMemberRejections(t *testing.T) {
	pub, key := keys(t)
	s := fixture()
	receipt, pe := receiptFixture(t, s, nil)
	expect := policy(t, s, s, pub)
	expect.Receipt = &pe
	art := seal(t, s, nil, receipt, key, expect)
	cases := []struct {
		name   string
		change func(*envelope, *offline.BundleManifest)
		resign bool
	}{
		{"tamper snapshot", func(e *envelope, m *offline.BundleManifest) { e.Members[0].Data[0] = 'x' }, false},
		{"tamper receipt", func(e *envelope, m *offline.BundleManifest) { e.Members[1].Data[0] = 'x' }, false},
		{"tamper proof rehash", func(e *envelope, m *offline.BundleManifest) {
			e.Members[1].Data = bytes.Replace(e.Members[1].Data, []byte("fixture-actor"), []byte("attacker"), 1)
			rehash(e, m)
		}, true},
		{"wrong hash", func(e *envelope, m *offline.BundleManifest) { m.Contents[0].SHA256 = strings.Repeat("0", 64) }, true},
		{"malformed hash", func(e *envelope, m *offline.BundleManifest) { m.Contents[0].SHA256 = "invalid" }, true},
		{"negative size", func(e *envelope, m *offline.BundleManifest) { m.Contents[0].Size = -1 }, true},
		{"wrong size", func(e *envelope, m *offline.BundleManifest) { m.Contents[1].Size++ }, true},
		{"total size", func(e *envelope, m *offline.BundleManifest) { m.TotalSize++ }, true},
		{"wrong type", func(e *envelope, m *offline.BundleManifest) { m.Contents[0].Type = "update_binary" }, true},
		{"wrong metadata", func(e *envelope, m *offline.BundleManifest) { m.Contents[0].Metadata = "other" }, true},
		{"unsafe member path", func(e *envelope, m *offline.BundleManifest) {
			e.Members[0].Name = "../../assessment.json"
			m.Contents[0].Name = e.Members[0].Name
		}, true},
		{"absolute path", func(e *envelope, m *offline.BundleManifest) {
			e.Members[0].Name = "/assessment.json"
			m.Contents[0].Name = e.Members[0].Name
		}, true},
		{"manifest member mismatch", func(e *envelope, m *offline.BundleManifest) { m.Contents[0].Name = "proof.json" }, true},
		{"unsigned extra", func(e *envelope, m *offline.BundleManifest) {
			e.Members = append(e.Members, member{"extra", []byte("x")})
		}, false},
		{"duplicate payload", func(e *envelope, m *offline.BundleManifest) { e.Members[1] = e.Members[0] }, false},
		{"duplicate signed member", func(e *envelope, m *offline.BundleManifest) {
			e.Members[1] = e.Members[0]
			m.Contents[1] = m.Contents[0]
			rehash(e, m)
		}, true},
		{"missing payload", func(e *envelope, m *offline.BundleManifest) { e.Members = e.Members[:1] }, false},
		{"missing manifest member", func(e *envelope, m *offline.BundleManifest) { m.Contents = m.Contents[:1] }, true},
		{"no members", func(e *envelope, m *offline.BundleManifest) { e.Members = nil }, false},
		{"empty payload", func(e *envelope, m *offline.BundleManifest) { e.Members[0].Data = nil; rehash(e, m) }, true},
		{"receipt size", func(e *envelope, m *offline.BundleManifest) {
			e.Members[1].Data = make([]byte, proof.MaxReceiptBytes+1)
			rehash(e, m)
		}, true},
		{"manifest version", func(e *envelope, m *offline.BundleManifest) { m.Version = "2" }, true},
		{"manifest description", func(e *envelope, m *offline.BundleManifest) { m.Description = "other" }, true},
		{"manifest source", func(e *envelope, m *offline.BundleManifest) { m.CreatedBy = "other" }, true},
		{"manifest time", func(e *envelope, m *offline.BundleManifest) { m.CreatedAt = m.CreatedAt.Add(1) }, true},
		{"manifest signature", func(e *envelope, m *offline.BundleManifest) { e.Bundle.Signature = strings.Repeat("0", 128) }, false},
		{"document version", func(e *envelope, m *offline.BundleManifest) {
			var d document
			json.Unmarshal(e.Members[0].Data, &d)
			d.Version = "other"
			e.Members[0].Data = marshal(t, d)
			rehash(e, m)
		}, true},
		{"forged drift", func(e *envelope, m *offline.BundleManifest) {
			var d document
			json.Unmarshal(e.Members[0].Data, &d)
			d.Drift = &Drift{SnapshotID: expect.SnapshotID}
			e.Members[0].Data = marshal(t, d)
			rehash(e, m)
		}, true},
		{"duplicate json", func(e *envelope, m *offline.BundleManifest) {
			e.Members[0].Data = append([]byte(`{"version":"other",`), e.Members[0].Data[1:]...)
			rehash(e, m)
		}, true},
		{"unknown json", func(e *envelope, m *offline.BundleManifest) {
			e.Members[0].Data = append([]byte(`{"unknown":true,`), e.Members[0].Data[1:]...)
			rehash(e, m)
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := mutateArtifact(t, art.Bytes(), key, tc.change, tc.resign)
			called := false
			_, err := Submit(context.Background(), raw, expect, func(context.Context, Delivery) (Acknowledgement, error) { called = true; return Acknowledgement{}, nil })
			if err == nil || called {
				t.Fatal("invalid artifact delivered")
			}
		})
	}
	for _, raw := range [][]byte{nil, []byte("null"), append(art.Bytes(), ' '), make([]byte, MaxArtifactBytes+1), append([]byte(`{"Members":[],`), art.Bytes()[1:]...)} {
		if _, e := Verify(raw, expect); e == nil {
			t.Fatal("encoding or bounds accepted")
		}
	}
}

func TestTrustedExpectationsAndKeyLengths(t *testing.T) {
	pub, key := keys(t)
	s := fixture()
	receipt, pe := receiptFixture(t, s, nil)
	expect := policy(t, s, s, pub)
	expect.Receipt = &pe
	art := seal(t, s, nil, receipt, key, expect)
	for _, n := range []int{0, 1, 31, 33, 63, 65} {
		t.Run("key lengths "+strings.Repeat("x", n), func(t *testing.T) {
			p := expect
			p.BundleKey = make([]byte, n)
			if n != 32 {
				if _, e := Verify(art.Bytes(), p); e == nil {
					t.Fatal("bad bundle key")
				}
			}
			p = expect
			r := pe
			r.SigningKey = make([]byte, n)
			p.Receipt = &r
			if _, e := Verify(art.Bytes(), p); e == nil {
				t.Fatal("bad proof key")
			}
			if _, e := Seal(s, nil, receipt, make([]byte, n), expect); e == nil {
				t.Fatal("bad private key")
			}
		})
	}
	cases := []struct {
		name   string
		change func(*Expectations)
	}{
		{"wrong bundle key", func(p *Expectations) { p.BundleKey, _ = keys(t) }}, {"wrong proof key", func(p *Expectations) { p.Receipt.SigningKey, _ = keys(t) }},
		{"tenant", func(p *Expectations) { p.TenantID++ }}, {"source", func(p *Expectations) { p.Source = "other" }}, {"baseline", func(p *Expectations) { p.BaselineID = strings.Repeat("0", 64) }}, {"snapshot", func(p *Expectations) { p.SnapshotID = strings.Repeat("0", 64) }},
		{"no receipt expectations", func(p *Expectations) { p.Receipt = nil }}, {"wrong check", func(p *Expectations) {
			p.Receipt.Checks = []proof.CheckExpectation{{Name: "other", ExpectedDigest: chain.Hash([]byte("x"))}}
		}}, {"wrong verifier", func(p *Expectations) { p.Receipt.VerifierID = "other" }}, {"wrong record", func(p *Expectations) { p.Receipt.RecordID = "proof:other" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := expect
			r := pe
			p.Receipt = &r
			tc.change(&p)
			if _, e := Verify(art.Bytes(), p); e == nil {
				t.Fatal("wrong expectation accepted")
			}
		})
	}
	if _, e := Seal(s, nil, nil, key, expect); e == nil {
		t.Fatal("missing required receipt")
	}
}

// Disposable fixture receiver, intentionally not a production persistence API.
type fixtureSink struct {
	mu        sync.Mutex
	data      map[string][]byte
	failAfter bool
	calls     int
}

func (s *fixtureSink) receive(_ context.Context, d Delivery) (Acknowledgement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if hash(d.Bytes) != d.ID {
		return Acknowledgement{}, errors.New("content identity mismatch")
	}
	if old, ok := s.data[d.ID]; ok && !bytes.Equal(old, d.Bytes) {
		return Acknowledgement{}, errors.New("identity conflict")
	}
	s.data[d.ID] = append([]byte(nil), d.Bytes...)
	if s.failAfter {
		s.failAfter = false
		return Acknowledgement{}, errors.New("fixture lost acknowledgement")
	}
	return Acknowledgement{ID: d.ID, Accepted: true}, nil
}
func TestSubmissionFailureRetryAndConcurrency(t *testing.T) {
	pub, key := keys(t)
	s := fixture()
	expect := policy(t, s, s, pub)
	art := seal(t, s, nil, nil, key, expect)
	sentinel := errors.New("fixture receiver failed")
	cases := []struct {
		name string
		sink Sink
	}{
		{"nil", nil}, {"error", func(context.Context, Delivery) (Acknowledgement, error) { return Acknowledgement{}, sentinel }},
		{"error with ack", func(_ context.Context, d Delivery) (Acknowledgement, error) {
			return Acknowledgement{d.ID, true}, sentinel
		}},
		{"missing ack", func(context.Context, Delivery) (Acknowledgement, error) { return Acknowledgement{}, nil }},
		{"wrong ack", func(context.Context, Delivery) (Acknowledgement, error) { return Acknowledgement{"other", true}, nil }},
		{"rejected", func(_ context.Context, d Delivery) (Acknowledgement, error) { return Acknowledgement{d.ID, false}, nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, e := Submit(context.Background(), art.Bytes(), expect, tc.sink)
			if e == nil || result.Acknowledged {
				t.Fatal("failure acknowledged")
			}
			if strings.HasPrefix(tc.name, "error") && !errors.Is(e, sentinel) {
				t.Fatal("swallowed receiver error")
			}
		})
	}
	sink := &fixtureSink{data: map[string][]byte{}, failAfter: true}
	result, e := Submit(context.Background(), art.Bytes(), expect, sink.receive)
	if e == nil || result.Acknowledged || len(sink.data) != 1 || sink.calls != 1 {
		t.Fatal("lost ack not pending or automatic retry")
	}
	result, e = Submit(context.Background(), art.Bytes(), expect, sink.receive)
	if e != nil || !result.Acknowledged || len(sink.data) != 1 || sink.calls != 2 {
		t.Fatal("explicit retry failed")
	}
	sink.data[art.ID()] = []byte("conflicting fixture record")
	result, e = Submit(context.Background(), art.Bytes(), expect, sink.receive)
	if e == nil || result.Acknowledged {
		t.Fatal("identity conflict swallowed")
	}
	sink = &fixtureSink{data: map[string][]byte{}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := Submit(ctx, art.Bytes(), expect, sink.receive); e == nil || sink.calls != 0 {
		t.Fatal("cancelled delivery called sink")
	}
	//lint:ignore SA1012 deliberately proves a nil context is rejected
	if _, e := Submit(nil, art.Bytes(), expect, sink.receive); e == nil {
		t.Fatal("nil context accepted")
	}
	ctx, cancel = context.WithCancel(context.Background())
	result, e = Submit(ctx, art.Bytes(), expect, func(_ context.Context, d Delivery) (Acknowledgement, error) {
		cancel()
		return Acknowledgement{d.ID, true}, nil
	})
	if e == nil || result.Acknowledged {
		t.Fatal("cancelled ack accepted")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := Submit(context.Background(), art.Bytes(), expect, sink.receive)
			if e != nil || !r.Acknowledged {
				t.Errorf("concurrent submission: %v", e)
			}
		}()
	}
	wg.Wait()
	if len(sink.data) != 1 || sink.calls != 8 {
		t.Fatal("concurrent retry duplicated")
	}
	before := art.Bytes()
	_, e = Submit(context.Background(), art.Bytes(), expect, func(_ context.Context, d Delivery) (Acknowledgement, error) {
		d.Bytes[0] = 'x'
		return Acknowledgement{d.ID, true}, nil
	})
	if e != nil || !bytes.Equal(before, art.Bytes()) {
		t.Fatal("sink mutated retained artifact")
	}
}

func TestDriftReceiptBindsCurrentSnapshotOnly(t *testing.T) {
	pub, key := keys(t)
	a := fixture()
	b := later()
	expect := policy(t, a, b, pub)
	old, oldPolicy := receiptFixture(t, a, nil)
	expect.Receipt = &oldPolicy
	if _, err := Seal(a, &b, old, key, expect); err == nil {
		t.Fatal("baseline receipt mislabeled as current")
	}
	current, pe := receiptFixture(t, b, nil)
	expect.Receipt = &pe
	art := seal(t, a, &b, current, key, expect)
	sink := &fixtureSink{data: map[string][]byte{}}
	got, err := Submit(context.Background(), art.Bytes(), expect, sink.receive)
	if err != nil || !got.Acknowledged || !art.ReceiptBound() {
		t.Fatal("current receipt submission failed", err)
	}
	// A valid signed document with invented drift is rejected even though both
	// observation pins and all payload hashes still match.
	forged := mutateArtifact(t, art.Bytes(), key, func(e *envelope, m *offline.BundleManifest) {
		var d document
		if err := json.Unmarshal(e.Members[0].Data, &d); err != nil {
			t.Fatal(err)
		}
		d.Drift.Changes[0].Status = "remediated"
		e.Members[0].Data = marshal(t, d)
		rehash(e, m)
	}, true)
	if _, err := Verify(forged, expect); err == nil {
		t.Fatal("forged comparison accepted")
	}
}

type cancellingContext struct {
	context.Context
	calls int
}

func (c *cancellingContext) Err() error {
	c.calls++
	if c.calls >= 2 {
		return context.Canceled
	}
	return nil
}
func TestCancellationBeforeSinkAndHashBounds(t *testing.T) {
	pub, key := keys(t)
	s := fixture()
	expect := policy(t, s, s, pub)
	art := seal(t, s, nil, nil, key, expect)
	ctx := &cancellingContext{Context: context.Background()}
	called := false
	r, err := Submit(ctx, art.Bytes(), expect, func(context.Context, Delivery) (Acknowledgement, error) { called = true; return Acknowledgement{}, nil })
	if !errors.Is(err, context.Canceled) || called || r.Acknowledged {
		t.Fatal("cancelled during verification dispatched")
	}
	s.Findings[0].FingerprintHash = strings.Repeat("a", MaxSnapshotBytes+1)
	if _, err := Baseline(s); err == nil {
		t.Fatal("unbounded fingerprint accepted")
	}
	expect.SnapshotID = strings.Repeat("a", MaxArtifactBytes+1)
	if _, err := Verify(art.Bytes(), expect); err == nil {
		t.Fatal("unbounded expected digest accepted")
	}
}

func TestSignatureEncodingHasOneContentIdentity(t *testing.T) {
	pub, key := keys(t)
	s := fixture()
	expect := policy(t, s, s, pub)
	art := seal(t, s, nil, nil, key, expect)
	var e envelope
	if err := json.Unmarshal(art.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	e.Bundle.Signature = strings.ToUpper(e.Bundle.Signature)
	if _, err := offline.VerifyBundle(e.Bundle, pub); err != nil {
		t.Fatal("fixture should retain valid signature", err)
	}
	if _, err := Verify(marshal(t, e), expect); err == nil {
		t.Fatal("alternate unsigned signature spelling changed content identity")
	}
}
