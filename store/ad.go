package store

import (
	"encoding/json"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// InsertADScanResult stores an AD scan result and returns its ID.
func (db *DB) InsertADScanResult(r *model.ADScanResult) (int64, error) {
	if r.TenantID == 0 {
		r.TenantID = 1
	}
	catJSON, err := json.Marshal(r.CategoryScores)
	if err != nil {
		return 0, err
	}
	resultsJSON, err := json.Marshal(r.Results)
	if err != nil {
		return 0, err
	}
	now := time.Now()
	res, err := db.conn.Exec(`
		INSERT INTO ad_scan_results (tenant_id, server, base_dn, overall_score,
			category_scores, total_checks, passed_checks, failed_checks,
			results_json, scanned_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.TenantID, r.ServerAddress, r.BaseDN, r.OverallScore,
		string(catJSON), r.TotalChecks, r.PassedChecks, r.FailedChecks,
		string(resultsJSON), now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetADScanResult retrieves a single AD scan result by ID.
func (db *DB) GetADScanResult(id int64, tenantID ...int64) (*model.ADScanResult, error) {
	var r model.ADScanResult
	var catJSON, resultsJSON string
	query := `SELECT id, tenant_id, server, base_dn, overall_score,
			category_scores, total_checks, passed_checks, failed_checks,
			results_json, scanned_at
		FROM ad_scan_results WHERE id = ?`
	args := []interface{}{id}
	if len(tenantID) > 0 && tenantID[0] != 0 {
		query += " AND tenant_id = ?"
		args = append(args, tenantID[0])
	}
	err := db.conn.QueryRow(query, args...).Scan(
		&r.ID, &r.TenantID, &r.ServerAddress, &r.BaseDN, &r.OverallScore,
		&catJSON, &r.TotalChecks, &r.PassedChecks, &r.FailedChecks,
		&resultsJSON, &r.ScannedAt,
	)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(catJSON), &r.CategoryScores); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(resultsJSON), &r.Results); err != nil {
		return nil, err
	}
	r.NotAssessedChecks = max(0, r.TotalChecks-r.PassedChecks-r.FailedChecks)
	return &r, nil
}

// ListADScanResults returns all AD scan results for a tenant.
func (db *DB) ListADScanResults(tenantID int64) ([]model.ADScanResult, error) {
	if tenantID == 0 {
		tenantID = 1
	}
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, server, base_dn, overall_score,
			category_scores, total_checks, passed_checks, failed_checks,
			results_json, scanned_at
		FROM ad_scan_results WHERE tenant_id = ?
		ORDER BY scanned_at DESC`, tenantID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []model.ADScanResult
	for rows.Next() {
		var r model.ADScanResult
		var catJSON, resultsJSON string
		if err := rows.Scan(
			&r.ID, &r.TenantID, &r.ServerAddress, &r.BaseDN, &r.OverallScore,
			&catJSON, &r.TotalChecks, &r.PassedChecks, &r.FailedChecks,
			&resultsJSON, &r.ScannedAt,
		); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(catJSON), &r.CategoryScores); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(resultsJSON), &r.Results); err != nil {
			return nil, err
		}
		r.NotAssessedChecks = max(0, r.TotalChecks-r.PassedChecks-r.FailedChecks)
		results = append(results, r)
	}
	return results, rows.Err()
}
