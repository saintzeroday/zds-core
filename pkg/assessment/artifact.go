package assessment

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/saintzeroday/zds-core/offline"
	"github.com/saintzeroday/zds-core/pkg/proof"
)

const MaxArtifactBytes = 4 << 20

// Expectations are trusted local configuration, never populated from an artifact.
// SnapshotID binds the current observation (or baseline for a baseline-only
// artifact). BaselineID also pins the comparison base. Receipt is optional, but
// when supplied requires exactly one corresponding existing Proof receipt.
type Expectations struct {
	TenantID   int64
	Source     string
	BaselineID string
	SnapshotID string
	BundleKey  ed25519.PublicKey
	Receipt    *proof.Expectations
}

type document struct {
	Version  string    `json:"version"`
	Baseline Snapshot  `json:"baseline"`
	Current  *Snapshot `json:"current"`
	Drift    *Drift    `json:"drift"`
}
type member struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}
type envelope struct {
	Bundle  offline.SignedBundle `json:"bundle"`
	Members []member             `json:"members"`
}

// Artifact is immutable to consumers: bytes are private and returned as copies.
// ReceiptBound reports only a verified lifecycle receipt bound to this snapshot
// and one existing finding. It is never an assessment-wide security verdict.
type Artifact struct {
	raw          []byte
	id           string
	tenantID     int64
	snapshotID   string
	receiptBound bool
}

func (a *Artifact) Bytes() []byte {
	if a == nil {
		return nil
	}
	return append([]byte(nil), a.raw...)
}
func (a *Artifact) ID() string {
	if a == nil {
		return ""
	}
	return a.id
}
func (a *Artifact) ReceiptBound() bool { return a != nil && a.receiptBound }

func makeDocument(baseline Snapshot, current *Snapshot) (document, error) {
	b, err := Baseline(baseline)
	if err != nil {
		return document{}, err
	}
	d := document{Version: Version, Baseline: b}
	if current != nil {
		c, err := Baseline(*current)
		if err != nil {
			return document{}, err
		}
		drift, err := Compare(b, c)
		if err != nil {
			return document{}, err
		}
		d.Current = &c
		d.Drift = &drift
	}
	return d, nil
}
func target(d document) Snapshot {
	if d.Current != nil {
		return *d.Current
	}
	return d.Baseline
}

// Seal uses the canonical offline manifest/signature and then performs the same
// complete validation as import. It never manufactures a Proof receipt.
func Seal(baseline Snapshot, current *Snapshot, receipt []byte, key ed25519.PrivateKey, expect Expectations) (*Artifact, error) {
	if len(key) != ed25519.PrivateKeySize || len(receipt) > proof.MaxReceiptBytes {
		return nil, errors.New("invalid signing key or receipt size")
	}
	d, err := makeDocument(baseline, current)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	ms := []member{{Name: "assessment.json", Data: data}}
	if len(receipt) > 0 {
		ms = append(ms, member{Name: "proof.json", Data: append([]byte(nil), receipt...)})
	}
	items := make([]offline.BundleItem, 0, len(ms))
	for _, m := range ms {
		items = append(items, offline.BundleItem{Name: m.Name, Type: "config", SHA256: hash(m.Data), Size: int64(len(m.Data)), Metadata: Version})
	}
	m := offline.CreateManifest(items, target(d).Source, Version)
	// Explicit fixture time makes repeated serialization deterministic.
	m.CreatedAt = time.Unix(target(d).ObservedAt, 0).UTC()
	signed, err := offline.SignBundle(m, key)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(envelope{Bundle: *signed, Members: ms})
	if err != nil {
		return nil, err
	}
	return Verify(raw, expect)
}

// Verify checks signed manifest, every exact payload hash/size/type/name, closed
// membership, canonical encodings, recomputed drift and out-of-band scope pins.
// It does not extract files. offline.VerifyItem is path-only; this bounded memory
// adapter compares the same SHA-256 commitment directly, using chain.Hash.
func Verify(raw []byte, expect Expectations) (*Artifact, error) {
	if len(raw) == 0 || len(raw) > MaxArtifactBytes || len(expect.BundleKey) != ed25519.PublicKeySize || expect.TenantID <= 0 || !label(expect.Source) || !hashOK(expect.BaselineID) || !hashOK(expect.SnapshotID) {
		return nil, errors.New("invalid artifact bounds or trusted expectations")
	}
	var e envelope
	if err := decode(raw, &e); err != nil {
		return nil, err
	}
	if len(e.Members) < 1 || len(e.Members) > 2 || len(e.Bundle.Manifest) > 16<<10 || len(e.Bundle.Signature) != 2*ed25519.SignatureSize || strings.ToLower(e.Bundle.Signature) != e.Bundle.Signature {
		return nil, errors.New("invalid artifact members")
	}
	m, err := offline.VerifyBundle(e.Bundle, expect.BundleKey)
	if err != nil {
		return nil, err
	}
	if err := decode(e.Bundle.Manifest, &offline.BundleManifest{}); err != nil {
		return nil, err
	}
	if m.Version != "1.0" || m.Description != Version || m.CreatedBy != expect.Source || len(m.Contents) != len(e.Members) {
		return nil, errors.New("invalid assessment manifest")
	}
	total := int64(0)
	for i, p := range e.Members {
		name := "assessment.json"
		limit := 3 * MaxSnapshotBytes
		if i == 1 {
			name = "proof.json"
			limit = proof.MaxReceiptBytes
		}
		item := m.Contents[i]
		if p.Name != name || item.Name != name || item.Type != "config" || item.Metadata != Version || len(p.Data) == 0 || len(p.Data) > limit || item.Size != int64(len(p.Data)) || !hashOK(item.SHA256) || hash(p.Data) != item.SHA256 {
			return nil, errors.New("invalid assessment payload")
		}
		total += item.Size
	}
	if total != m.TotalSize {
		return nil, errors.New("invalid manifest total size")
	}
	var d document
	if err := decode(e.Members[0].Data, &d); err != nil {
		return nil, err
	}
	canonical, err := makeDocument(d.Baseline, d.Current)
	if err != nil {
		return nil, err
	}
	canonicalBytes, _ := json.Marshal(canonical)
	if !bytes.Equal(canonicalBytes, e.Members[0].Data) {
		return nil, errors.New("invalid snapshot or drift canonical content")
	}
	s := target(d)
	bid, _ := SnapshotID(d.Baseline)
	sid, _ := SnapshotID(s)
	if s.TenantID != expect.TenantID || s.Source != expect.Source || bid != expect.BaselineID || sid != expect.SnapshotID || !m.CreatedAt.Equal(time.Unix(s.ObservedAt, 0).UTC()) {
		return nil, errors.New("artifact scope mismatch")
	}
	hasReceipt := len(e.Members) == 2
	if hasReceipt != (expect.Receipt != nil) {
		return nil, errors.New("receipt and trusted policy must both be present")
	}
	if hasReceipt {
		if len(expect.Receipt.SigningKey) != ed25519.PublicKeySize {
			return nil, errors.New("invalid pinned proof key")
		}
		r, err := proof.VerifyOffline(e.Members[1].Data, *expect.Receipt)
		if err != nil {
			return nil, err
		}
		evidence, err := SnapshotEvidence(s, expect.Receipt.Finding.FindingID)
		if err != nil {
			return nil, err
		}
		if evidence.Reference.Finding != expect.Receipt.Finding {
			return nil, errors.New("receipt finding snapshot mismatch")
		}
		bound := false
		for _, ref := range r.Lifecycle.Input.Evidence {
			if ref == evidence.Reference {
				bound = true
			}
		}
		if !bound {
			return nil, errors.New("receipt does not bind assessment evidence")
		}
	}
	return &Artifact{raw: append([]byte(nil), raw...), id: hash(raw), tenantID: s.TenantID, snapshotID: sid, receiptBound: hasReceipt}, nil
}

// decode accepts only exact compact Go JSON encoding. Re-encoding rejects unknown,
// duplicated, case-aliased, lossy UTF-8 and trailing fields/data without a parser.
func decode(raw []byte, v any) error {
	if !utf8.Valid(raw) {
		return errors.New("invalid artifact text")
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return errors.New("invalid artifact encoding")
	}
	b, err := json.Marshal(v)
	if err != nil || !bytes.Equal(b, raw) {
		return errors.New("noncanonical artifact encoding")
	}
	return nil
}

// Delivery is a private-copy payload for one trusted local receiver call. The
// receiver must atomically persist ID/content and ACK, and reject identity
// conflicts. A sink is trusted code, not a sandbox or a network transport.
type Delivery struct {
	ID         string
	TenantID   int64
	SnapshotID string
	Bytes      []byte
}
type Acknowledgement struct {
	ID       string
	Accepted bool
}
type Sink func(context.Context, Delivery) (Acknowledgement, error)
type Submission struct {
	ID           string
	Acknowledged bool
}

// Submit performs one fully validated delivery. Errors/missing ACK leave the
// returned result unacknowledged. Caller retains bytes and explicitly retries;
// durable idempotency belongs to the receiver. No loop, deletion or queue exists.
func Submit(ctx context.Context, raw []byte, expect Expectations, sink Sink) (Submission, error) {
	result := Submission{}
	if ctx == nil || sink == nil {
		return result, errors.New("context and trusted sink required")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	a, err := Verify(raw, expect)
	if err != nil {
		return result, err
	}
	result.ID = a.ID()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	ack, err := sink(ctx, Delivery{ID: a.ID(), TenantID: a.tenantID, SnapshotID: a.snapshotID, Bytes: a.Bytes()})
	if err != nil {
		return result, fmt.Errorf("local submission unacknowledged: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if !ack.Accepted || ack.ID != a.ID() {
		return result, errors.New("local submission missing matching acknowledgement")
	}
	result.Acknowledged = true
	return result, nil
}
