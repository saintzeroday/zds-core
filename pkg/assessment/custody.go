package assessment

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/saintzeroday/zds-core/chain"
)

// ObservationBytes exposes the existing canonical assessment document. This is
// evidence of a transformation, not the verified-remediation lifecycle in Proof.
func ObservationBytes(baseline Snapshot, current *Snapshot) ([]byte, error) {
	d, err := makeDocument(baseline, current)
	if err != nil {
		return nil, err
	}
	return json.Marshal(d)
}

// VerifyObservation independently canonicalizes snapshots and recomputes drift.
// Scope pins come from local policy; a receipt cannot supply its own trust.
func VerifyObservation(raw []byte, expect Expectations) error {
	if len(raw) == 0 || len(raw) > 3*MaxSnapshotBytes || expect.TenantID <= 0 || !label(expect.Source) || !hashOK(expect.BaselineID) || !hashOK(expect.SnapshotID) {
		return errors.New("invalid observation expectations")
	}
	var d document
	if err := decode(raw, &d); err != nil {
		return err
	}
	canonical, err := ObservationBytes(d.Baseline, d.Current)
	if err != nil {
		return err
	}
	if string(canonical) != string(raw) {
		return errors.New("invalid observation or drift")
	}
	b, _ := SnapshotID(d.Baseline)
	s := target(d)
	id, _ := SnapshotID(s)
	if b != expect.BaselineID || id != expect.SnapshotID || s.TenantID != expect.TenantID || s.Source != expect.Source {
		return errors.New("observation scope mismatch")
	}
	return nil
}

// AnchorObservation uses the existing custody record and PortableProof, never a
// remediation receipt or finding state transition. Callers verify source bytes
// before anchoring. Retry re-exports the same content-addressed record.
func AnchorObservation(raw []byte, expect Expectations, anchor chain.Anchor) (*chain.PortableProof, error) {
	if err := VerifyObservation(raw, expect); err != nil {
		return nil, err
	}
	a, ok := anchor.(chain.ProofExporter)
	if !ok || !a.Enabled() {
		return nil, errors.New("local proof exporter required")
	}
	id := "assessment:" + hash(raw)
	h := chain.Hash(raw)
	previous, found, err := a.LookupHash(id)
	if err != nil {
		return nil, err
	}
	if found && previous != h {
		return nil, errors.New("assessment custody conflict")
	}
	if !found {
		if err := a.Append(id, chain.RecordCustody, h, strconv.FormatInt(expect.TenantID, 10), 0); err != nil {
			return nil, err
		}
	}
	p, err := a.ExportProof(id)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("missing custody proof")
	}
	// Local exporter trust is sufficient to check internal consistency here.
	// Offline consumers still MUST provide an independently pinned key.
	if err := VerifyObservationProof(raw, p, expect, p.Block.SignerPubKey[:]); err != nil {
		return nil, err
	}
	return p, nil
}

func VerifyObservationProof(raw []byte, p *chain.PortableProof, expect Expectations, key ed25519.PublicKey) error {
	if err := VerifyObservation(raw, expect); err != nil {
		return err
	}
	return chain.VerifyPortableProof(p, key, "assessment:"+hash(raw), strconv.FormatInt(expect.TenantID, 10), chain.RecordCustody, chain.Hash(raw))
}
