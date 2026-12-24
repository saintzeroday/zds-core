package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/connector/malcolm"
	"github.com/saintzeroday/zds-core/model"
)

const malcolmProvenance = "operator-selected Malcolm export; source assertions, not independently verified packet evidence"

type MalcolmBatch struct {
	ID            int64           `json:"id"`
	TenantID      int64           `json:"tenant_id"`
	AssetID       int64           `json:"asset_id"`
	ReportSHA256  string          `json:"report_sha256"`
	Envelope      json.RawMessage `json:"envelope,omitempty"`
	Provenance    string          `json:"provenance"`
	ImportedAt    string          `json:"imported_at"`
	DocumentCount int             `json:"document_count"`
	AlertCount    int             `json:"alert_count"`
}
type MalcolmImportResult struct {
	BatchID           int64 `json:"batch_id"`
	Documents         int   `json:"documents"`
	Alerts            int   `json:"alerts"`
	NewDocuments      int   `json:"new_documents"`
	NewFindings       int   `json:"new_findings"`
	Duplicate         bool  `json:"duplicate"`
	MetadataRefreshes int   `json:"metadata_refreshes,omitempty"`
}

// ImportMalcolm binds untrusted source documents to a trusted existing asset.
// One transaction covers the envelope, immutable documents and normal findings.
func (db *DB) ImportMalcolm(tenant, asset int64, input []byte) (*MalcolmImportResult, error) {
	if tenant <= 0 || asset <= 0 {
		return nil, errors.New("positive tenant and existing asset required")
	}
	if len(input) == 0 || len(input) > malcolm.MaxBytes {
		return nil, errors.New("malcolm export size out of bounds")
	}
	b := bytes.Clone(input)
	batch, err := malcolm.Parse(b)
	if err != nil {
		return nil, err
	}
	db.upsertMu.Lock()
	defer db.upsertMu.Unlock()
	tx, err := db.conn.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`UPDATE malcolm_batches SET id=id WHERE 0`); err != nil {
		return nil, err
	}
	var ip string
	if err = tx.QueryRow(`SELECT ip_address FROM assets WHERE id=? AND tenant_id=?`, asset, tenant).Scan(&ip); err != nil {
		return nil, errors.New("asset not found in selected tenant")
	}
	alerts := 0
	for _, d := range batch.Documents {
		if !d.MatchesIP(ip) {
			return nil, errors.New("document endpoint does not match the selected asset")
		}
		if d.Kind == "alert" {
			alerts++
		}
	}
	result := &MalcolmImportResult{Documents: len(batch.Documents), Alerts: alerts}
	hash := malcolm.Hash(b)
	var existing []byte
	err = tx.QueryRow(`SELECT id,envelope FROM malcolm_batches WHERE tenant_id=? AND asset_id=? AND report_sha256=?`, tenant, asset, hash).Scan(&result.BatchID, &existing)
	if err == nil {
		if !bytes.Equal(b, existing) {
			return nil, errors.New("stored malcolm envelope integrity conflict")
		}
		result.Duplicate = true
		if err = tx.Commit(); err != nil {
			return nil, err
		}
		return result, nil
	}
	if err != sql.ErrNoRows {
		return nil, err
	}
	res, err := tx.Exec(`INSERT INTO malcolm_batches(tenant_id,asset_id,report_sha256,envelope,provenance,imported_at,document_count,alert_count) VALUES(?,?,?,?,?,?,?,?)`, tenant, asset, hash, b, malcolmProvenance, time.Now().UTC().Format(time.RFC3339Nano), len(batch.Documents), alerts)
	if err != nil {
		return nil, err
	}
	result.BatchID, err = res.LastInsertId()
	if err != nil {
		return nil, err
	}
	for _, d := range batch.Documents {
		var id int64
		var sourceHash string
		err = tx.QueryRow(`SELECT id,source_sha256 FROM malcolm_documents WHERE tenant_id=? AND asset_id=? AND source_index=? AND document_id=?`, tenant, asset, d.Index, d.ID).Scan(&id, &sourceHash)
		if err == nil {
			if sourceHash != d.SHA256 {
				var normalized []byte
				if err = tx.QueryRow(`SELECT normalized FROM malcolm_documents WHERE id=? AND tenant_id=? AND asset_id=?`, id, tenant, asset).Scan(&normalized); err != nil {
					return nil, err
				}
				var original malcolm.Document
				if json.Unmarshal(normalized, &original) != nil || malcolm.Hash(original.Source) != sourceHash || !malcolm.SameCaptureSource(original.Source, d.Source) {
					return nil, errors.New("malcolm document identity changed; original evidence retained")
				}
				// Keep the first immutable document/finding. The new batch retains
				// this replay's complete raw envelope and its separate byte hash.
				result.MetadataRefreshes++
			}
		} else if err == sql.ErrNoRows {
			var findingID any
			if d.Kind == "alert" {
				identity := malcolm.Hash([]byte(d.Index + "\x00" + d.ID))
				evidence := fmt.Sprintf("Malcolm %s/%s; observed %s; %s -> %s", d.Index, d.ID, d.Timestamp.Format(time.RFC3339Nano), d.SourceIP, d.DestinationIP)
				if d.CommunityID != "" {
					evidence += "; Community ID " + d.CommunityID
				}
				if d.ZeekUID != "" {
					evidence += "; Zeek UID " + d.ZeekUID
				}
				evidence += ". Imported detection assertion; validate packet evidence before concluding compromise."
				f := model.Finding{
					TenantID: tenant, AssetID: asset, Scanner: "malcolm-suricata",
					ScannerFindingID: d.SignatureID, Category: "network_detection",
					Title: d.Signature, Severity: d.Severity, Port: d.DestinationPort,
					Protocol: d.Transport, DiscoveredAt: d.Timestamp, State: model.StateOpen,
					RawOutput:       string(d.Source),
					Evidence:        evidence,
					FingerprintHash: model.Fingerprint("malcolm-suricata", asset, "document", identity),
				}
				var count int
				if err = tx.QueryRow(`SELECT COUNT(*) FROM findings WHERE tenant_id=? AND fingerprint_hash=?`, tenant, f.FingerprintHash).Scan(&count); err != nil {
					return nil, err
				}
				if count != 0 {
					return nil, errors.New("malcolm finding identity conflict")
				}
				fid, e := insertFinding(tx, &f)
				if e != nil {
					return nil, e
				}
				findingID = fid
				result.NewFindings++
			}
			normalized, e := json.Marshal(d)
			if e != nil {
				return nil, e
			}
			row, e := tx.Exec(`INSERT INTO malcolm_documents(tenant_id,asset_id,source_index,document_id,source_sha256,normalized,finding_id) VALUES(?,?,?,?,?,?,?)`, tenant, asset, d.Index, d.ID, d.SHA256, normalized, findingID)
			if e != nil {
				return nil, e
			}
			id, e = row.LastInsertId()
			if e != nil {
				return nil, e
			}
			result.NewDocuments++
		} else {
			return nil, err
		}
		if _, err = tx.Exec(`INSERT INTO malcolm_batch_documents(batch_id,document_id) VALUES(?,?)`, result.BatchID, id); err != nil {
			return nil, err
		}
	}
	if result.MetadataRefreshes > 0 {
		provenance := fmt.Sprintf("%s; %d ingestion timestamp replays; original capture evidence retained", malcolmProvenance, result.MetadataRefreshes)
		if _, err = tx.Exec(`UPDATE malcolm_batches SET provenance=? WHERE id=? AND tenant_id=?`, provenance, result.BatchID, tenant); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func (db *DB) ListMalcolmBatches(tenant int64) ([]MalcolmBatch, error) {
	if tenant <= 0 {
		return nil, errors.New("positive tenant required")
	}
	rows, err := db.conn.Query(`SELECT id,tenant_id,asset_id,report_sha256,provenance,imported_at,document_count,alert_count FROM malcolm_batches WHERE tenant_id=? ORDER BY id DESC LIMIT 50`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MalcolmBatch{}
	for rows.Next() {
		var b MalcolmBatch
		if err = rows.Scan(&b.ID, &b.TenantID, &b.AssetID, &b.ReportSHA256, &b.Provenance, &b.ImportedAt, &b.DocumentCount, &b.AlertCount); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (db *DB) GetMalcolmBatch(id, tenant int64) (*MalcolmBatch, error) {
	if id <= 0 || tenant <= 0 {
		return nil, errors.New("positive batch and tenant required")
	}
	var b MalcolmBatch
	err := db.conn.QueryRow(`SELECT id,tenant_id,asset_id,report_sha256,envelope,provenance,imported_at,document_count,alert_count FROM malcolm_batches WHERE id=? AND tenant_id=?`, id, tenant).Scan(&b.ID, &b.TenantID, &b.AssetID, &b.ReportSHA256, &b.Envelope, &b.Provenance, &b.ImportedAt, &b.DocumentCount, &b.AlertCount)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if malcolm.Hash(b.Envelope) != b.ReportSHA256 {
		return nil, errors.New("stored malcolm export integrity mismatch")
	}
	return &b, nil
}
