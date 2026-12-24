package store

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// InsertFinding inserts a new finding and returns its ID.
func (db *DB) InsertFinding(f *model.Finding) (int64, error) {
	return insertFinding(db.conn, f)
}

// findingSQL is shared by the existing DB and bounded transactional imports.
type findingSQL interface {
	Exec(string, ...any) (sql.Result, error)
	QueryRow(string, ...any) *sql.Row
}

func insertFinding(conn findingSQL, f *model.Finding) (int64, error) {
	if f.TenantID == 0 {
		f.TenantID = 1
	}
	if f.State == "" {
		f.State = model.StateOpen
	}
	now := time.Now()
	res, err := conn.Exec(`
		INSERT INTO findings (tenant_id, asset_id, scanner, scanner_finding_id, category,
			title, severity, evidence, raw_output,
			vulnerability_id, cve_id, cwe_id,
			cvss_base_score, cvss_base_vector, cvss_v4_score, cvss_v4_vector,
			epss_score, epss_percentile, in_kev, kev_due_date,
			exploit_available, exploit_maturity,
			port, protocol, service,
			fingerprint_hash, is_duplicate, duplicate_of_id,
			state, remediation_due_date, assigned_to,
			discovered_at, updated_at)
		VALUES (?, ?, ?, ?, ?,
			?, ?, ?, ?,
			?, ?, ?,
			?, ?, ?, ?,
			?, ?, ?, ?,
			?, ?,
			?, ?, ?,
			?, ?, ?,
			?, ?, ?,
			?, ?)`,
		f.TenantID, f.AssetID, f.Scanner, f.ScannerFindingID, f.Category,
		f.Title, f.Severity, f.Evidence, f.RawOutput,
		f.VulnerabilityID, f.CVEID, f.CWEID,
		f.CVSSBaseScore, f.CVSSBaseVector, f.CVSSv4Score, f.CVSSv4Vector,
		f.EPSSScore, f.EPSSPercentile, boolToInt(f.InKEV), f.KEVDueDate,
		boolToInt(f.ExploitAvail), f.ExploitMaturity,
		f.Port, f.Protocol, f.Service,
		f.FingerprintHash, boolToInt(f.IsDuplicate), f.DuplicateOfID,
		f.State, f.RemediationDueDate, f.AssignedTo,
		f.DiscoveredAt, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpsertFinding inserts a finding or updates it if a matching fingerprint exists.
// Returns the finding ID and whether it was newly created.
func (db *DB) UpsertFinding(f *model.Finding) (int64, bool, error) {
	// Serialize the read-then-write so concurrent upserts of the same fingerprint
	// can't both miss the SELECT and double-insert.
	db.upsertMu.Lock()
	defer db.upsertMu.Unlock()
	return upsertFinding(db.conn, f)
}

// UpsertFindings applies a group of findings in one transaction. It keeps the
// same tenant-scoped fingerprint semantics as UpsertFinding while avoiding a
// separate autocommit for every finding in scanner imports. The whole group is
// atomic: on any failure no finding from this call is committed.
func (db *DB) UpsertFindings(findings []*model.Finding) ([]int64, []bool, error) {
	if len(findings) == 0 {
		return []int64{}, []bool{}, nil
	}
	for i, finding := range findings {
		if finding == nil {
			return nil, nil, fmt.Errorf("finding %d is nil", i)
		}
	}

	db.upsertMu.Lock()
	defer db.upsertMu.Unlock()

	tx, err := db.conn.Begin()
	if err != nil {
		return nil, nil, fmt.Errorf("beginning finding batch: %w", err)
	}
	ids := make([]int64, 0, len(findings))
	created := make([]bool, 0, len(findings))
	for i, finding := range findings {
		id, isNew, upsertErr := upsertFinding(tx, finding)
		if upsertErr != nil {
			_ = tx.Rollback()
			return nil, nil, fmt.Errorf("upserting finding %d: %w", i, upsertErr)
		}
		ids = append(ids, id)
		created = append(created, isNew)
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("committing finding batch: %w", err)
	}
	return ids, created, nil
}

func upsertFinding(conn findingSQL, f *model.Finding) (int64, bool, error) {

	if f.TenantID == 0 {
		f.TenantID = 1
	}
	if f.State == "" {
		f.State = model.StateOpen
	}
	if f.FingerprintHash == "" {
		return 0, false, nil
	}

	// Check for existing finding with same fingerprint
	var existingID int64
	err := conn.QueryRow(`
		SELECT id FROM findings WHERE fingerprint_hash = ? AND tenant_id = ?`,
		f.FingerprintHash, f.TenantID,
	).Scan(&existingID)

	if err == nil {
		// Found existing — update last-seen fields
		now := time.Now()
		_, err = conn.Exec(`
			UPDATE findings SET
				severity = CASE WHEN ? != '' THEN ? ELSE severity END,
				evidence = CASE WHEN ? != '' THEN ? ELSE evidence END,
				cvss_base_score = CASE WHEN ? > 0 THEN ? ELSE cvss_base_score END,
				cvss_base_vector = CASE WHEN ? != '' THEN ? ELSE cvss_base_vector END,
				epss_score = CASE WHEN ? > 0 THEN ? ELSE epss_score END,
				epss_percentile = CASE WHEN ? > 0 THEN ? ELSE epss_percentile END,
				in_kev = CASE WHEN ? = 1 THEN 1 ELSE in_kev END,
				exploit_available = CASE WHEN ? = 1 THEN 1 ELSE exploit_available END,
				updated_at = ?
			WHERE id = ?`,
			f.Severity, f.Severity,
			f.Evidence, f.Evidence,
			f.CVSSBaseScore, f.CVSSBaseScore,
			f.CVSSBaseVector, f.CVSSBaseVector,
			f.EPSSScore, f.EPSSScore,
			f.EPSSPercentile, f.EPSSPercentile,
			boolToInt(f.InKEV), boolToInt(f.ExploitAvail),
			now, existingID,
		)
		if err != nil {
			return 0, false, err
		}
		return existingID, false, nil
	}

	if err != sql.ErrNoRows {
		return 0, false, err
	}

	// No match — insert new
	id, err := insertFinding(conn, f)
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// ListFindingsByAsset returns all findings for an asset, most recent first.
func (db *DB) ListFindingsByAsset(assetID int64) ([]model.Finding, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_id, scanner, scanner_finding_id, category,
			title, severity, evidence, raw_output,
			vulnerability_id, cve_id, cwe_id,
			cvss_base_score, cvss_base_vector, cvss_v4_score, cvss_v4_vector,
			epss_score, epss_percentile, in_kev, kev_due_date,
			exploit_available, exploit_maturity,
			port, protocol, service,
			fingerprint_hash, is_duplicate, duplicate_of_id,
			state, remediation_due_date, assigned_to,
			discovered_at, updated_at
		FROM findings WHERE asset_id = ? ORDER BY discovered_at DESC`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}

// ListFindingsByTenant returns all findings for a given tenant.
func (db *DB) ListFindingsByTenant(tenantID int64) ([]model.Finding, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_id, scanner, scanner_finding_id, category,
			title, severity, evidence, raw_output,
			vulnerability_id, cve_id, cwe_id,
			cvss_base_score, cvss_base_vector, cvss_v4_score, cvss_v4_vector,
			epss_score, epss_percentile, in_kev, kev_due_date,
			exploit_available, exploit_maturity,
			port, protocol, service,
			fingerprint_hash, is_duplicate, duplicate_of_id,
			state, remediation_due_date, assigned_to,
			discovered_at, updated_at
		FROM findings WHERE tenant_id = ? ORDER BY discovered_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}

// UpdateFindingState transitions a finding to a new state with timestamp tracking.
func (db *DB) UpdateFindingState(id int64, state string) error {
	now := time.Now()
	switch state {
	case model.StateRemediated:
		_, err := db.conn.Exec(`UPDATE findings SET state = ?, remediated_at = ?, updated_at = ? WHERE id = ?`,
			state, now, now, id)
		return err
	case model.StateRiskAccepted:
		_, err := db.conn.Exec(`UPDATE findings SET state = ?, risk_accepted_at = ?, updated_at = ? WHERE id = ?`,
			state, now, now, id)
		return err
	default:
		_, err := db.conn.Exec(`UPDATE findings SET state = ?, updated_at = ? WHERE id = ?`,
			state, now, id)
		return err
	}
}

// GetFinding returns a single finding by ID, scoped to tenantID; returns nil if
// not found or owned by another tenant.
func (db *DB) GetFinding(id, tenantID int64) (*model.Finding, error) {
	return getFinding(db.conn, id, tenantID)
}

func getFinding(conn interface{ QueryRow(string, ...any) *sql.Row }, id, tenantID int64) (*model.Finding, error) {
	var f model.Finding
	var inKEV, exploitAvail, isDuplicate int
	err := conn.QueryRow(`
		SELECT id, tenant_id, asset_id, scanner, scanner_finding_id, category,
			title, severity, evidence, raw_output,
			vulnerability_id, cve_id, cwe_id,
			cvss_base_score, cvss_base_vector, cvss_v4_score, cvss_v4_vector,
			epss_score, epss_percentile, in_kev, kev_due_date,
			exploit_available, exploit_maturity,
			port, protocol, service,
			fingerprint_hash, is_duplicate, duplicate_of_id,
			state, remediation_due_date, assigned_to,
			discovered_at, updated_at
		FROM findings WHERE id = ? AND tenant_id = ?`, id, tenantID,
	).Scan(
		&f.ID, &f.TenantID, &f.AssetID, &f.Scanner, &f.ScannerFindingID, &f.Category,
		&f.Title, &f.Severity, &f.Evidence, &f.RawOutput,
		&f.VulnerabilityID, &f.CVEID, &f.CWEID,
		&f.CVSSBaseScore, &f.CVSSBaseVector, &f.CVSSv4Score, &f.CVSSv4Vector,
		&f.EPSSScore, &f.EPSSPercentile, &inKEV, &f.KEVDueDate,
		&exploitAvail, &f.ExploitMaturity,
		&f.Port, &f.Protocol, &f.Service,
		&f.FingerprintHash, &isDuplicate, &f.DuplicateOfID,
		&f.State, &f.RemediationDueDate, &f.AssignedTo,
		&f.DiscoveredAt, &f.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f.InKEV = inKEV != 0
	f.ExploitAvail = exploitAvail != 0
	f.IsDuplicate = isDuplicate != 0
	return &f, nil
}

// ListFindingCVEIDs returns distinct CVE IDs from all findings that have one.
func (db *DB) ListFindingCVEIDs() ([]string, error) {
	rows, err := db.conn.Query(`
		SELECT DISTINCT cve_id FROM findings WHERE cve_id != '' ORDER BY cve_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// UpdateFindingVulnData propagates vulnerability data to all findings with a matching CVE ID.
func (db *DB) UpdateFindingVulnData(v *model.Vulnerability) (int64, error) {
	now := time.Now()
	res, err := db.conn.Exec(`
		UPDATE findings SET
			vulnerability_id = ?,
			cvss_base_score = ?, cvss_base_vector = ?,
			cvss_v4_score = ?, cvss_v4_vector = ?,
			epss_score = ?, epss_percentile = ?,
			in_kev = ?, kev_due_date = ?,
			exploit_available = ?, exploit_maturity = ?,
			updated_at = ?
		WHERE cve_id = ?`,
		v.ID,
		v.CVSSv3Score, v.CVSSv3Vector,
		v.CVSSv4Score, v.CVSSv4Vector,
		v.EPSSScore, v.EPSSPercentile,
		boolToInt(v.InKEV), v.KEVDueDate,
		boolToInt(v.ExploitAvail), v.ExploitMaturity,
		now, v.CVEID,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func scanFindings(rows *sql.Rows) ([]model.Finding, error) {
	var findings []model.Finding
	for rows.Next() {
		var f model.Finding
		var inKEV, exploitAvail, isDuplicate int
		if err := rows.Scan(
			&f.ID, &f.TenantID, &f.AssetID, &f.Scanner, &f.ScannerFindingID, &f.Category,
			&f.Title, &f.Severity, &f.Evidence, &f.RawOutput,
			&f.VulnerabilityID, &f.CVEID, &f.CWEID,
			&f.CVSSBaseScore, &f.CVSSBaseVector, &f.CVSSv4Score, &f.CVSSv4Vector,
			&f.EPSSScore, &f.EPSSPercentile, &inKEV, &f.KEVDueDate,
			&exploitAvail, &f.ExploitMaturity,
			&f.Port, &f.Protocol, &f.Service,
			&f.FingerprintHash, &isDuplicate, &f.DuplicateOfID,
			&f.State, &f.RemediationDueDate, &f.AssignedTo,
			&f.DiscoveredAt, &f.UpdatedAt,
		); err != nil {
			return nil, err
		}
		f.InKEV = inKEV != 0
		f.ExploitAvail = exploitAvail != 0
		f.IsDuplicate = isDuplicate != 0
		findings = append(findings, f)
	}
	return findings, rows.Err()
}
