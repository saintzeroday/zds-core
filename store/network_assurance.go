package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	na "github.com/saintzeroday/zds-core/connector/networkassurance"
)

const networkProvenance = "trusted-local-host import of untrusted exported configuration assertions; no live collection, authenticated report identity or proof receipt"

// NetworkAssessment retains the whole original envelope, including coverage,
// guidance and limitations. The hash is over exact input bytes, not source labels.
type NetworkAssessment struct {
	ID           int64           `json:"id"`
	TenantID     int64           `json:"tenant_id"`
	AssetID      int64           `json:"asset_id"`
	ReportSHA256 string          `json:"report_sha256"`
	Envelope     json.RawMessage `json:"envelope"`
	Engine       string          `json:"engine"`
	Provenance   string          `json:"provenance"`
	ImportedAt   string          `json:"imported_at"`
	FindingIDs   []int64         `json:"finding_ids"`
}
type NetworkImportResult struct {
	ID           int64   `json:"id"`
	ReportSHA256 string  `json:"report_sha256"`
	Duplicate    bool    `json:"duplicate"`
	FindingIDs   []int64 `json:"finding_ids"`
}

// ImportNetworkAssessment is a single atomic operation. Tenant/asset authority
// comes only from the host. No result or caller object is mutated before commit.
func (db *DB) ImportNetworkAssessment(tenant, asset int64, input []byte) (*NetworkImportResult, error) {
	if tenant <= 0 || asset <= 0 {
		return nil, errors.New("positive tenant and existing asset required")
	}
	if len(input) == 0 || len(input) > na.MaxBytes {
		return nil, errors.New("network assessment report size out of bounds")
	}
	b := bytes.Clone(input)
	report, err := na.Parse(b)
	if err != nil {
		return nil, err
	}
	hash := na.Hash(b)
	db.upsertMu.Lock()
	defer db.upsertMu.Unlock()
	tx, err := db.conn.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Acquire SQLite's writer lock before ANY reads. Unlike an in-process mutex,
	// this serializes imports on independent DB handles/processes as well. No rows
	// are touched; other scanners retain their existing persistence semantics.
	if _, err = tx.Exec(`UPDATE network_assessments SET id=id WHERE 0`); err != nil {
		return nil, err
	}
	var owned int64
	if err = tx.QueryRow(`SELECT id FROM assets WHERE id=? AND tenant_id=?`, asset, tenant).Scan(&owned); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("asset not found in tenant")
		}
		return nil, err
	}
	var id int64
	var existing []byte
	var idsJSON string
	err = tx.QueryRow(`SELECT id,envelope,finding_ids FROM network_assessments WHERE tenant_id=? AND asset_id=? AND report_sha256=?`, tenant, asset, hash).Scan(&id, &existing, &idsJSON)
	if err == nil {
		var ids []int64
		if !bytes.Equal(existing, b) || json.Unmarshal([]byte(idsJSON), &ids) != nil {
			return nil, errors.New("stored assessment identity conflict")
		}
		if err = tx.Commit(); err != nil {
			return nil, err
		}
		return &NetworkImportResult{id, hash, true, ids}, nil
	}
	if err != sql.ErrNoRows {
		return nil, err
	}
	res, err := tx.Exec(`INSERT INTO network_assessments(tenant_id,asset_id,report_sha256,envelope,engine,provenance,imported_at) VALUES(?,?,?,?,?,?,?)`, tenant, asset, hash, b, report.Engine, networkProvenance, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return nil, err
	}
	ids := []int64{}
	for _, f := range na.Findings(report, tenant, asset) {
		// Never repair/collapse legacy duplicate rows or silently pick a winner.
		var count int
		var matching int
		err = tx.QueryRow(`SELECT COUNT(*),COALESCE(SUM(CASE WHEN asset_id=? AND scanner=? AND scanner_finding_id=? AND category=? THEN 1 ELSE 0 END),0) FROM findings WHERE tenant_id=? AND fingerprint_hash=?`, asset, f.Scanner, f.ScannerFindingID, f.Category, tenant, f.FingerprintHash).Scan(&count, &matching)
		if err != nil {
			return nil, err
		}
		if count > 1 || count != matching {
			return nil, errors.New("ambiguous historical finding identity")
		}
		fid, _, e := upsertFinding(tx, &f)
		if e != nil {
			return nil, e
		}
		ids = append(ids, fid)
	}
	encoded, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(`UPDATE network_assessments SET finding_ids=? WHERE id=?`, string(encoded), id); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return &NetworkImportResult{id, hash, false, ids}, nil
}

// GetNetworkAssessment is explicitly tenant-scoped. It returns nil when absent
// or owned by another tenant, and never dispatches private evidence elsewhere.
func (db *DB) GetNetworkAssessment(id, tenant int64) (*NetworkAssessment, error) {
	if id <= 0 || tenant <= 0 {
		return nil, errors.New("positive assessment and tenant required")
	}
	a := &NetworkAssessment{}
	var ids string
	err := db.conn.QueryRow(`SELECT id,tenant_id,asset_id,report_sha256,envelope,engine,provenance,imported_at,finding_ids FROM network_assessments WHERE id=? AND tenant_id=?`, id, tenant).Scan(&a.ID, &a.TenantID, &a.AssetID, &a.ReportSHA256, &a.Envelope, &a.Engine, &a.Provenance, &a.ImportedAt, &ids)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal([]byte(ids), &a.FindingIDs) != nil || na.Hash(a.Envelope) != a.ReportSHA256 {
		return nil, errors.New("invalid stored network assessment")
	}
	return a, nil
}
