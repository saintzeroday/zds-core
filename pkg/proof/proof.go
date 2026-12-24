// Package proof binds an existing Finding lifecycle to a portable SaintChain
// receipt. It does not change findings, execute remediation, or authenticate
// remote verifiers. See docs/proof/README.md for the trusted application boundary.
package proof

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/model"
)

const (
	Version          = "zds-proof-lifecycle-v1"
	MaxReceiptBytes  = 64 << 10
	MaxEvidenceBytes = 1 << 20
	MaxItems         = 16
)

// SourceKind preserves the epistemic distinction, not the truth of the source.
type SourceKind string

const (
	Observation    SourceKind = "observation"
	Transformation SourceKind = "transformation"
	Inference      SourceKind = "inference"
	HumanAssertion SourceKind = "human_assertion"
	Proposal       SourceKind = "proposal"
	ToolAction     SourceKind = "tool_action"
)

// FindingBinding references canonical identity and a bounded model.Finding
// snapshot. It is a receipt reference, not a replacement Finding or Tenant.
type FindingBinding struct {
	TenantID    int64    `json:"tenant_id"`
	FindingID   int64    `json:"finding_id"`
	AssetID     int64    `json:"asset_id"`
	Fingerprint string   `json:"fingerprint"`
	Digest      [32]byte `json:"digest"`
}

// EvidenceRef carries caller-owned provenance identifiers, never raw evidence.
type EvidenceRef struct {
	ID          string         `json:"id"`
	Finding     FindingBinding `json:"finding"`
	Digest      [32]byte       `json:"digest"`
	Kind        SourceKind     `json:"kind"`
	Source      string         `json:"source"`
	Provenance  string         `json:"provenance"`
	CollectedAt int64          `json:"collected_at"`
}

type EvidenceInput struct {
	Reference EvidenceRef
	Data      []byte
}

// RemediationRef references an existing action and its input snapshot. Only a
// tool action is eligible for this verified-remediation receipt slice.
type RemediationRef struct {
	ID      string         `json:"id"`
	Actor   string         `json:"actor"`
	Kind    SourceKind     `json:"kind"`
	Finding FindingBinding `json:"finding"`
	Digest  [32]byte       `json:"digest"`
}

type LifecycleInput struct {
	Version     string         `json:"version"`
	RecordID    string         `json:"record_id"`
	Finding     FindingBinding `json:"finding"`
	Evidence    []EvidenceRef  `json:"evidence"`
	Remediation RemediationRef `json:"remediation"`
}

// CheckExpectation is configured by the trusted application, separately from
// remediation input. Digests are SHA-256 of exact expected measurement bytes.
type CheckExpectation struct {
	Name           string   `json:"name"`
	ExpectedDigest [32]byte `json:"expected_digest"`
}

type CheckReceipt struct {
	Name           string   `json:"name"`
	ExpectedDigest [32]byte `json:"expected_digest"`
	ActualDigest   [32]byte `json:"actual_digest"`
	Passed         bool     `json:"passed"`
}

type VerificationResult struct {
	InputDigest [32]byte
	Checks      []CheckReceipt
	Evidence    EvidenceInput
}

// TrustedVerifier must be supplied by trusted application wiring, never decoded
// from a request or selected by a remediator. ID is NOT remote authentication.
// Verify must obtain independent evidence and respect ctx. It receives no power
// to modify the persisted Finding. Independence is an application trust premise.
type TrustedVerifier struct {
	ID     string
	Checks []CheckExpectation
	Verify func(context.Context, LifecycleInput, [32]byte) (VerificationResult, error)
}

type VerificationReceipt struct {
	VerifierID  string         `json:"verifier_id"`
	InputDigest [32]byte       `json:"input_digest"`
	Checks      []CheckReceipt `json:"checks"`
	Evidence    EvidenceRef    `json:"evidence"`
}

type Lifecycle struct {
	Input        LifecycleInput      `json:"input"`
	Verification VerificationReceipt `json:"verification"`
	State        string              `json:"state"`
}

type Receipt struct {
	Lifecycle Lifecycle           `json:"lifecycle"`
	Anchor    chain.PortableProof `json:"anchor"`
}

type Request struct {
	RecordID    string
	Finding     model.Finding
	Evidence    []EvidenceInput
	Remediation RemediationRef
	// Exact existing action-record bytes; hashed, never executed or exported.
	RemediationData []byte
}

// Adapter serializes its trusted verifier. The embedded Anchor serializes its
// own operations; callers must not mutate arguments concurrently with calls.
type Adapter struct {
	mu       sync.Mutex
	anchor   chain.ProofExporter
	verifier TrustedVerifier
}

func New(anchor chain.Anchor, verifier TrustedVerifier) (*Adapter, error) {
	p, ok := anchor.(chain.ProofExporter)
	if !ok || p == nil || !p.Enabled() {
		return nil, errors.New("enabled local proof anchor required")
	}
	if !textOK(verifier.ID) || verifier.Verify == nil || validateExpectations(verifier.Checks) != nil {
		return nil, errors.New("trusted independent verifier and checks required")
	}
	verifier.Checks = append([]CheckExpectation(nil), verifier.Checks...)
	return &Adapter{anchor: p, verifier: verifier}, nil
}

// BindFinding hashes the existing model snapshot without exporting its contents.
// The original fingerprint is preserved; this adapter cannot recompute a scanner
// fingerprint without the scanner's canonical location/primary-ID inputs.
func BindFinding(f model.Finding) (FindingBinding, error) {
	b := FindingBinding{TenantID: f.TenantID, FindingID: f.ID, AssetID: f.AssetID, Fingerprint: f.FingerprintHash}
	if f.State != model.StateOpen && f.State != model.StateInRemediation && f.State != model.StateRemediated {
		return FindingBinding{}, errors.New("finding state is not a remediation lifecycle")
	}
	// Reject lossy JSON replacement of invalid UTF-8 before making a digest.
	v := reflect.ValueOf(f)
	total := 0
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).Kind() == reflect.String {
			s := v.Field(i).String()
			total += len(s)
			if total > MaxReceiptBytes || !utf8.ValidString(s) {
				return FindingBinding{}, errors.New("invalid finding text")
			}
		}
	}
	raw, err := json.Marshal(f)
	if err != nil || len(raw) > MaxReceiptBytes {
		return FindingBinding{}, errors.New("invalid or oversized finding snapshot")
	}
	b.Digest = chain.Hash(raw)
	if !bindingOK(b) {
		return FindingBinding{}, errors.New("finding identity required")
	}
	return b, nil
}

// Create checks actual evidence bytes, calls the explicitly trusted independent
// verifier, then anchors the exact lifecycle. Failed/empty/incomplete verification
// returns no receipt. It never updates model/store state or dispatches an action.
func (a *Adapter) Create(ctx context.Context, req Request) (*Receipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !a.anchor.Enabled() {
		return nil, errors.New("anchor disabled")
	}
	f, err := BindFinding(req.Finding)
	if err != nil {
		return nil, err
	}
	in := LifecycleInput{Version: Version, RecordID: req.RecordID, Finding: f, Remediation: req.Remediation}
	if len(req.Evidence) == 0 || len(req.Evidence) > MaxItems {
		return nil, errors.New("bounded evidence required")
	}
	for _, e := range req.Evidence {
		if err := VerifyEvidence(e); err != nil {
			return nil, err
		}
		in.Evidence = append(in.Evidence, e.Reference)
	}
	if err := validateInput(in); err != nil {
		return nil, err
	}
	if len(req.RemediationData) == 0 || len(req.RemediationData) > MaxEvidenceBytes || chain.Hash(req.RemediationData) != in.Remediation.Digest {
		return nil, errors.New("missing or tampered remediation record")
	}
	if in.Remediation.Actor == a.verifier.ID {
		return nil, errors.New("remediation self-verification rejected")
	}
	inputHash := digest(in)
	// Callback gets its own slice so it cannot rewrite the content being signed.
	copyInput := in
	copyInput.Evidence = append([]EvidenceRef(nil), in.Evidence...)
	result, err := a.verifier.Verify(ctx, copyInput, inputHash)
	if err != nil {
		return nil, errors.New("independent verification failed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := VerifyEvidence(result.Evidence); err != nil {
		return nil, err
	}
	if len(result.Checks) != len(a.verifier.Checks) {
		return nil, errors.New("incomplete verification checks")
	}
	l := Lifecycle{Input: in, State: model.StateRemediated, Verification: VerificationReceipt{
		VerifierID: a.verifier.ID, InputDigest: result.InputDigest, Checks: append([]CheckReceipt(nil), result.Checks...), Evidence: result.Evidence.Reference,
	}}
	if err := validateLifecycle(l, a.verifier.ID, a.verifier.Checks); err != nil {
		return nil, err
	}
	h := digest(l)
	org := strconv.FormatInt(f.TenantID, 10)
	if err := a.anchor.Append(in.RecordID, chain.RecordFinding, h, org, 0); err != nil {
		return nil, errors.New("receipt anchor append failed")
	}
	return a.export(l)
}

// Export recovers a known lifecycle from the local anchor (including after
// reopen). Caller retains the lifecycle; the chain stores its digest only.
func (a *Adapter) Export(l Lifecycle) (*Receipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := validateLifecycle(l, a.verifier.ID, a.verifier.Checks); err != nil {
		return nil, err
	}
	return a.export(l)
}

func (a *Adapter) export(l Lifecycle) (*Receipt, error) {
	if !a.anchor.Enabled() {
		return nil, errors.New("anchor disabled")
	}
	h, found, err := a.anchor.LookupHash(l.Input.RecordID)
	if err != nil || !found || h != digest(l) {
		return nil, errors.New("receipt anchor absent or inconsistent")
	}
	p, err := a.anchor.ExportProof(l.Input.RecordID)
	if err != nil {
		return nil, errors.New("receipt proof export failed")
	}
	if p == nil {
		return nil, errors.New("receipt proof absent")
	}
	// Internal check only, not trust establishment for the offline consumer.
	if err := chain.VerifyPortableProof(p, p.Block.SignerPubKey[:], l.Input.RecordID, strconv.FormatInt(l.Input.Finding.TenantID, 10), chain.RecordFinding, h); err != nil {
		return nil, err
	}
	r := &Receipt{Lifecycle: l, Anchor: *p}
	if _, err := Encode(r); err != nil {
		return nil, err
	}
	return r, nil
}

// Expectations must come from the consumer's trusted local policy, not receipt
// fields. SaintChain rotates signing keys; pin this block's key out of band.
type Expectations struct {
	RecordID   string
	Finding    FindingBinding
	VerifierID string
	Checks     []CheckExpectation
	SigningKey ed25519.PublicKey
}

// Encode emits the sole accepted portable v1 JSON representation. Byte-for-byte
// canonical re-encoding on import rejects duplicate/aliased/unknown fields and
// malformed fixed-size arrays without introducing a second JSON parser.
func Encode(r *Receipt) ([]byte, error) {
	if r == nil {
		return nil, errors.New("receipt required")
	}
	if len(r.Lifecycle.Input.Evidence) > MaxItems || len(r.Lifecycle.Verification.Checks) > MaxItems || len(r.Anchor.Block.Entries) != 1 || len(r.Anchor.Inclusion.Siblings) != 0 || len(r.Anchor.Inclusion.Positions) != 0 || len(r.Anchor.Block.Signature) != ed25519.SignatureSize {
		return nil, errors.New("receipt shape exceeds bounds")
	}
	b, err := json.Marshal(r)
	if err != nil || len(b) > MaxReceiptBytes {
		return nil, errors.New("receipt exceeds encoding bounds")
	}
	return b, nil
}

// VerifyOffline proves signed receipt integrity against explicit expectations,
// not that an observation is true, current, complete, or remotely authenticated.
func VerifyOffline(raw []byte, expect Expectations) (*Receipt, error) {
	if len(raw) == 0 || len(raw) > MaxReceiptBytes || !utf8.Valid(raw) {
		return nil, errors.New("invalid receipt size or encoding")
	}
	if !textOK(expect.RecordID) || !bindingOK(expect.Finding) || !textOK(expect.VerifierID) || validateExpectations(expect.Checks) != nil {
		return nil, errors.New("trusted receipt expectations required")
	}
	var r Receipt
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return nil, errors.New("invalid receipt encoding")
	}
	canonical, err := Encode(&r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, errors.New("noncanonical receipt encoding")
	}
	l := r.Lifecycle
	if l.Input.RecordID != expect.RecordID || l.Input.Finding != expect.Finding {
		return nil, errors.New("receipt identity mismatch")
	}
	if err := validateLifecycle(l, expect.VerifierID, expect.Checks); err != nil {
		return nil, err
	}
	if err := chain.VerifyPortableProof(&r.Anchor, expect.SigningKey, expect.RecordID, strconv.FormatInt(expect.Finding.TenantID, 10), chain.RecordFinding, digest(l)); err != nil {
		return nil, err
	}
	return &r, nil
}

// VerifyEvidence checks supplied bytes only; it never opens a path or URL.
func VerifyEvidence(e EvidenceInput) error {
	if len(e.Data) == 0 || len(e.Data) > MaxEvidenceBytes || e.Reference.Digest != chain.Hash(e.Data) || !evidenceOK(e.Reference, e.Reference.Finding) {
		return errors.New("missing, invalid or tampered evidence")
	}
	return nil
}

// VerifyEvidenceSet verifies the exact sidecar bytes committed by a receipt.
// Call VerifyOffline with independently pinned expectations first: this function
// checks evidence availability/integrity, not signature trust or observation
// truth. It opens no files and requires the complete ordered evidence set.
func VerifyEvidenceSet(r *Receipt, action []byte, evidence []EvidenceInput, verification EvidenceInput) error {
	if r == nil || len(action) == 0 || len(action) > MaxEvidenceBytes || chain.Hash(action) != r.Lifecycle.Input.Remediation.Digest ||
		len(evidence) == 0 || len(evidence) > MaxItems || len(evidence) != len(r.Lifecycle.Input.Evidence) {
		return errors.New("missing or mismatched receipt evidence set")
	}
	for i, e := range evidence {
		if e.Reference != r.Lifecycle.Input.Evidence[i] {
			return errors.New("receipt evidence reference mismatch")
		}
		if err := VerifyEvidence(e); err != nil {
			return err
		}
	}
	if verification.Reference != r.Lifecycle.Verification.Evidence {
		return errors.New("receipt verification evidence mismatch")
	}
	return VerifyEvidence(verification)
}

func validateInput(in LifecycleInput) error {
	if in.Version != Version || !textOK(in.RecordID) || !strings.HasPrefix(in.RecordID, "proof:") || !bindingOK(in.Finding) || len(in.Evidence) == 0 || len(in.Evidence) > MaxItems {
		return errors.New("invalid lifecycle input")
	}
	seen := map[string]bool{}
	for _, e := range in.Evidence {
		if !evidenceOK(e, in.Finding) || seen[e.ID] {
			return errors.New("invalid or duplicate lifecycle evidence")
		}
		seen[e.ID] = true
	}
	r := in.Remediation
	if !textOK(r.ID) || !textOK(r.Actor) || r.Kind != ToolAction || r.Finding != in.Finding || r.Digest == [32]byte{} {
		return errors.New("scoped remediation action reference required")
	}
	return nil
}

func validateLifecycle(l Lifecycle, verifier string, checks []CheckExpectation) error {
	if err := validateInput(l.Input); err != nil {
		return err
	}
	v := l.Verification
	if l.State != model.StateRemediated || !textOK(verifier) || v.VerifierID != verifier || verifier == l.Input.Remediation.Actor || v.InputDigest != digest(l.Input) || validateExpectations(checks) != nil || len(v.Checks) != len(checks) {
		return errors.New("independent verification linkage required")
	}
	if !evidenceOK(v.Evidence, l.Input.Finding) || (v.Evidence.Kind != Observation && v.Evidence.Kind != ToolAction) {
		return errors.New("independent measurement evidence required")
	}
	for _, e := range l.Input.Evidence {
		if v.Evidence.ID == e.ID {
			return errors.New("verification evidence must be independently referenced")
		}
	}
	for i, c := range v.Checks {
		if c.Name != checks[i].Name || !c.Passed || c.ExpectedDigest != checks[i].ExpectedDigest || c.ActualDigest != c.ExpectedDigest {
			return errors.New("failed or incomplete verification checks")
		}
	}
	return nil
}

func validateExpectations(cs []CheckExpectation) error {
	if len(cs) == 0 || len(cs) > MaxItems {
		return errors.New("bounded checks required")
	}
	seen := map[string]bool{}
	for _, c := range cs {
		if !textOK(c.Name) || c.ExpectedDigest == [32]byte{} || seen[c.Name] {
			return errors.New("invalid expected check")
		}
		seen[c.Name] = true
	}
	return nil
}

func evidenceOK(e EvidenceRef, f FindingBinding) bool {
	return bindingOK(f) && e.Finding == f && textOK(e.ID) && textOK(e.Source) && textOK(e.Provenance) && e.CollectedAt > 0 && e.Digest != [32]byte{} && kindOK(e.Kind)
}
func kindOK(k SourceKind) bool {
	switch k {
	case Observation, Transformation, Inference, HumanAssertion, Proposal, ToolAction:
		return true
	}
	return false
}
func bindingOK(f FindingBinding) bool {
	if len(f.Fingerprint) != 64 {
		return false
	}
	b, err := hex.DecodeString(f.Fingerprint)
	return f.TenantID > 0 && f.FindingID > 0 && f.AssetID > 0 && f.Digest != [32]byte{} && err == nil && len(b) == 32 && hex.EncodeToString(b) == f.Fingerprint
}
func textOK(s string) bool {
	if len(s) == 0 || len(s) > 256 || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func digest(v any) [32]byte { b, _ := json.Marshal(v); return chain.Hash(b) }
