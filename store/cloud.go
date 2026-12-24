package store

import (
	"encoding/json"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// InsertM365ScanResult stores an M365 scan result and returns its ID.
func (db *DB) InsertM365ScanResult(r *model.M365ScanResult) (int64, error) {
	if r.TenantID == 0 {
		r.TenantID = 1
	}
	catJSON, err := json.Marshal(r.CategoryScores)
	if err != nil {
		return 0, err
	}
	now := time.Now()
	res, err := db.conn.Exec(`
		INSERT INTO m365_scan_results (tenant_id, azure_tenant_id, overall_score,
			category_scores, total_checks, passed_checks, failed_checks,
			results_json, scanned_at, evidence_source, evidence_collected_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.TenantID, r.AzureTenantID, r.OverallScore,
		string(catJSON), r.TotalChecks, r.PassedChecks, r.FailedChecks,
		r.ResultsJSON, now, r.EvidenceSource, r.EvidenceCollectedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetM365ScanResult retrieves a single M365 scan result by ID.
func (db *DB) GetM365ScanResult(id int64, tenantID ...int64) (*model.M365ScanResult, error) {
	var r model.M365ScanResult
	var catJSON string
	query := `SELECT id, tenant_id, azure_tenant_id, overall_score,
			category_scores, total_checks, passed_checks, failed_checks,
			results_json, scanned_at, evidence_source, evidence_collected_at
		FROM m365_scan_results WHERE id = ?`
	args := []interface{}{id}
	if len(tenantID) > 0 && tenantID[0] != 0 {
		query += " AND tenant_id = ?"
		args = append(args, tenantID[0])
	}
	err := db.conn.QueryRow(query, args...).Scan(
		&r.ID, &r.TenantID, &r.AzureTenantID, &r.OverallScore,
		&catJSON, &r.TotalChecks, &r.PassedChecks, &r.FailedChecks,
		&r.ResultsJSON, &r.ScannedAt, &r.EvidenceSource, &r.EvidenceCollectedAt,
	)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(catJSON), &r.CategoryScores); err != nil {
		return nil, err
	}
	r.NotAssessedChecks = max(0, r.TotalChecks-r.PassedChecks-r.FailedChecks)
	return &r, nil
}

// ListM365ScanResults returns all M365 scan results for a tenant.
func (db *DB) ListM365ScanResults(tenantID int64) ([]model.M365ScanResult, error) {
	if tenantID == 0 {
		tenantID = 1
	}
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, azure_tenant_id, overall_score,
			category_scores, total_checks, passed_checks, failed_checks,
			results_json, scanned_at, evidence_source, evidence_collected_at
		FROM m365_scan_results WHERE tenant_id = ?
		ORDER BY scanned_at DESC`, tenantID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []model.M365ScanResult
	for rows.Next() {
		var r model.M365ScanResult
		var catJSON string
		if err := rows.Scan(
			&r.ID, &r.TenantID, &r.AzureTenantID, &r.OverallScore,
			&catJSON, &r.TotalChecks, &r.PassedChecks, &r.FailedChecks,
			&r.ResultsJSON, &r.ScannedAt, &r.EvidenceSource, &r.EvidenceCollectedAt,
		); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(catJSON), &r.CategoryScores); err != nil {
			return nil, err
		}
		r.NotAssessedChecks = max(0, r.TotalChecks-r.PassedChecks-r.FailedChecks)
		results = append(results, r)
	}
	return results, rows.Err()
}
