package store

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"sort"

	"github.com/saintzeroday/zds-core/chain"
	na "github.com/saintzeroday/zds-core/connector/networkassurance"
	"github.com/saintzeroday/zds-core/pkg/assessment"
)

// NetworkDriftProof transports canonical assessment evidence and an existing
// SaintChain custody receipt. Original source bytes remain available offline.
// It asserts report transformation integrity only, never remediation or truth.
type NetworkDriftProof struct {
	Baseline        assessment.Snapshot  `json:"baseline"`
	Current         assessment.Snapshot  `json:"current"`
	Drift           assessment.Drift     `json:"drift"`
	BaselineReports []na.SnapshotReport  `json:"baseline_reports"`
	CurrentReports  []na.SnapshotReport  `json:"current_reports"`
	Receipt         *chain.PortableProof `json:"receipt"`
}

const MaxNetworkDriftBytes = 12 << 20

func (db *DB) NetworkSnapshot(tenant int64, scope, ids []int64, observed int64) (assessment.Snapshot, []na.SnapshotReport, error) {
	var zero assessment.Snapshot
	if tenant <= 0 || len(scope) == 0 || len(scope) > assessment.MaxAssets || len(ids) > assessment.MaxAssets {
		return zero, nil, errors.New("invalid network snapshot scope")
	}
	// Scope is trusted host input, checked even for assets absent from this batch.
	for _, id := range scope {
		var owned int64
		if err := db.conn.QueryRow(`SELECT id FROM assets WHERE id=? AND tenant_id=?`, id, tenant).Scan(&owned); err != nil {
			return zero, nil, errors.New("snapshot asset outside tenant")
		}
	}
	reports := []na.SnapshotReport{}
	total := 0
	for _, id := range ids {
		a, err := db.GetNetworkAssessment(id, tenant)
		if err != nil {
			return zero, nil, err
		}
		if a == nil {
			return zero, nil, errors.New("snapshot report outside tenant")
		}
		total += len(a.Envelope)
		if total > na.MaxBytes {
			return zero, nil, errors.New("snapshot reports exceed bound")
		}
		parsed, err := na.Parse(a.Envelope)
		if err != nil {
			return zero, nil, err
		}
		fs := na.Findings(parsed, tenant, a.AssetID)
		if len(fs) != len(a.FindingIDs) {
			return zero, nil, errors.New("stored finding mapping mismatch")
		}
		for i, f := range fs {
			var stored int64
			if err := db.conn.QueryRow(`SELECT id FROM findings WHERE id=? AND tenant_id=? AND asset_id=? AND scanner=? AND fingerprint_hash=?`, a.FindingIDs[i], tenant, a.AssetID, na.Source, f.FingerprintHash).Scan(&stored); err != nil {
				return zero, nil, errors.New("stored finding identity mismatch")
			}
		}
		reports = append(reports, na.SnapshotReport{AssetID: a.AssetID, SHA256: a.ReportSHA256, Data: bytes.Clone(a.Envelope), FindingIDs: append([]int64(nil), a.FindingIDs...)})
	}
	sort.Slice(reports, func(i, j int) bool { return reports[i].AssetID < reports[j].AssetID })
	s, err := na.Snapshot(tenant, scope, observed, reports)
	return s, reports, err
}

func (db *DB) ProveNetworkDrift(tenant int64, scope, before, after []int64, baselineAt, observedAt int64, anchor chain.Anchor) (*NetworkDriftProof, error) {
	b, br, err := db.NetworkSnapshot(tenant, scope, before, baselineAt)
	if err != nil {
		return nil, err
	}
	c, cr, err := db.NetworkSnapshot(tenant, scope, after, observedAt)
	if err != nil {
		return nil, err
	}
	d, err := assessment.Compare(b, c)
	if err != nil {
		return nil, err
	}
	p := &NetworkDriftProof{Baseline: b, Current: c, Drift: d, BaselineReports: br, CurrentReports: cr}
	// Independent readback, including exact bytes and identity mappings, must match
	// the first normalization before any signature is issued.
	rb, rbr, err := db.NetworkSnapshot(tenant, scope, before, baselineAt)
	if err != nil {
		return nil, err
	}
	rc, rcr, err := db.NetworkSnapshot(tenant, scope, after, observedAt)
	if err != nil {
		return nil, err
	}
	original, _ := json.Marshal([]any{b, c, br, cr})
	readback, _ := json.Marshal([]any{rb, rc, rbr, rcr})
	if !bytes.Equal(original, readback) {
		return nil, errors.New("assessment source changed during verification")
	}
	expect := networkExpectations(b, c)
	raw, err := networkDriftEvidence(p, expect)
	if err != nil {
		return nil, err
	}
	bounded, err := json.Marshal(p)
	if err != nil || len(bounded) > MaxNetworkDriftBytes-(64<<10) {
		return nil, errors.New("network proof exceeds bound")
	}
	p.Receipt, err = assessment.AnchorObservation(raw, expect, anchor)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(p)
	if err != nil || len(encoded) > MaxNetworkDriftBytes {
		return nil, errors.New("network proof exceeds bound")
	}
	return p, nil
}
func networkExpectations(b, c assessment.Snapshot) assessment.Expectations {
	bid, _ := assessment.SnapshotID(b)
	cid, _ := assessment.SnapshotID(c)
	return assessment.Expectations{TenantID: c.TenantID, Source: na.Source, BaselineID: bid, SnapshotID: cid}
}
func networkDriftEvidence(p *NetworkDriftProof, expect assessment.Expectations) ([]byte, error) {
	if p == nil {
		return nil, errors.New("network proof required")
	}
	b, err := na.Snapshot(expect.TenantID, p.Baseline.Scope, p.Baseline.ObservedAt, p.BaselineReports)
	if err != nil {
		return nil, err
	}
	c, err := na.Snapshot(expect.TenantID, p.Current.Scope, p.Current.ObservedAt, p.CurrentReports)
	if err != nil {
		return nil, err
	}
	d, err := assessment.Compare(b, c)
	if err != nil {
		return nil, err
	}
	supplied, _ := json.Marshal([]any{p.Baseline, p.Current, p.Drift})
	computed, _ := json.Marshal([]any{b, c, d})
	if !bytes.Equal(supplied, computed) {
		return nil, errors.New("network proof evidence mismatch")
	}
	raw, err := assessment.ObservationBytes(b, &c)
	if err != nil {
		return nil, err
	}
	return raw, assessment.VerifyObservation(raw, expect)
}

// VerifyNetworkDrift is offline: no DB, ledger, path access, or execution. It
// rechecks original reports, normalization, drift, explicit pins and signature.
func VerifyNetworkDrift(raw []byte, expect assessment.Expectations, key ed25519.PublicKey) error {
	if len(raw) == 0 || len(raw) > MaxNetworkDriftBytes {
		return errors.New("network proof size out of bounds")
	}
	var p NetworkDriftProof
	if err := json.Unmarshal(raw, &p); err != nil {
		return errors.New("invalid network proof")
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, raw) {
		return errors.New("noncanonical network proof")
	}
	data, err := networkDriftEvidence(&p, expect)
	if err != nil {
		return err
	}
	return assessment.VerifyObservationProof(data, p.Receipt, expect, key)
}
