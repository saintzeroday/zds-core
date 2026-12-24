package store

import (
	"fmt"

	"github.com/saintzeroday/zds-core/model"
)

// SeverityCounts holds finding counts by severity level.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Total    int `json:"total"`
}

// AssetSummaryRow holds an asset with its finding severity breakdown.
type AssetSummaryRow struct {
	AssetID          int64  `json:"asset_id"`
	Context          string `json:"context"`
	IPAddress        string `json:"ip_address"`
	Hostname         string `json:"hostname"`
	OSFamily         string `json:"os_family"`
	AssetType        string `json:"asset_type"`
	Criticality      string `json:"criticality"`
	IsInternetFacing bool   `json:"is_internet_facing"`
	LifecycleStatus  string `json:"lifecycle_status"`
	Critical         int    `json:"finding_critical"`
	High             int    `json:"finding_high"`
	Medium           int    `json:"finding_medium"`
	Low              int    `json:"finding_low"`
	Info             int    `json:"finding_info"`
	Total            int    `json:"finding_total"`
}

// FindingRow holds a finding with its associated asset info for reporting.
type FindingRow struct {
	model.Finding
	AssetIP       string `json:"asset_ip"`
	AssetHostname string `json:"asset_hostname"`
	AssetContext  string `json:"asset_context"`
}

// ComplianceStats holds aggregated data for compliance reporting.
type ComplianceStats struct {
	TotalAssets          int `json:"total_assets"`
	InternalAssets       int `json:"internal_assets"`
	ExternalAssets       int `json:"external_assets"`
	AssetsWithFindings   int `json:"assets_with_findings"`
	TotalSoftware        int `json:"total_software"`
	EOLSoftware          int `json:"eol_software"`
	OpenCritical         int `json:"open_critical"`
	OpenHigh             int `json:"open_high"`
	KEVOpenFindings      int `json:"kev_open_findings"`
	ExternalCriticalHigh int `json:"external_critical_high"`
	UnassignedCritHigh   int `json:"unassigned_crit_high"`
}

// CountFindingsBySeverity returns open finding counts grouped by severity.
func (db *DB) CountFindingsBySeverity(tenantID int64) (*SeverityCounts, error) {
	rows, err := db.conn.Query(`
		SELECT severity, COUNT(*) FROM findings
		WHERE tenant_id = ? AND state = 'open'
		GROUP BY severity`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	c := &SeverityCounts{}
	for rows.Next() {
		var sev string
		var count int
		if err := rows.Scan(&sev, &count); err != nil {
			return nil, err
		}
		switch sev {
		case "critical":
			c.Critical = count
		case "high":
			c.High = count
		case "medium":
			c.Medium = count
		case "low":
			c.Low = count
		case "info":
			c.Info = count
		}
		c.Total += count
	}
	return c, rows.Err()
}

// CountAssetsByContext returns internal and external asset counts.
func (db *DB) CountAssetsByContext(tenantID int64) (internal, external int, err error) {
	rows, err := db.conn.Query(`
		SELECT context, COUNT(*) FROM assets
		WHERE tenant_id = ?
		GROUP BY context`, tenantID)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()

	for rows.Next() {
		var ctx string
		var count int
		if err := rows.Scan(&ctx, &count); err != nil {
			return 0, 0, err
		}
		switch ctx {
		case "internal":
			internal = count
		case "external":
			external = count
		}
	}
	return internal, external, rows.Err()
}

// ListAssetSummaries returns assets with their open finding severity breakdowns.
func (db *DB) ListAssetSummaries(tenantID int64, context string) ([]AssetSummaryRow, error) {
	query := `
		SELECT a.id, a.context, a.ip_address, a.hostname, a.os_family,
			a.asset_type, a.criticality, a.is_internet_facing, a.lifecycle_status,
			COALESCE(SUM(CASE WHEN f.severity = 'critical' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN f.severity = 'high' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN f.severity = 'medium' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN f.severity = 'low' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN f.severity = 'info' THEN 1 ELSE 0 END), 0),
			COUNT(f.id)
		FROM assets a
		LEFT JOIN findings f ON f.asset_id = a.id AND f.state = 'open'
		WHERE a.tenant_id = ?`
	args := []interface{}{tenantID}
	if context != "" {
		query += " AND a.context = ?"
		args = append(args, context)
	}
	query += " GROUP BY a.id ORDER BY COUNT(f.id) DESC, a.ip_address"

	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAssetSummaryRows(rows)
}

// TopAssetsByFindings returns the N assets with the most open findings.
func (db *DB) TopAssetsByFindings(tenantID int64, limit int) ([]AssetSummaryRow, error) {
	rows, err := db.conn.Query(`
		SELECT a.id, a.context, a.ip_address, a.hostname, a.os_family,
			a.asset_type, a.criticality, a.is_internet_facing, a.lifecycle_status,
			COALESCE(SUM(CASE WHEN f.severity = 'critical' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN f.severity = 'high' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN f.severity = 'medium' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN f.severity = 'low' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN f.severity = 'info' THEN 1 ELSE 0 END), 0),
			COUNT(f.id)
		FROM assets a
		JOIN findings f ON f.asset_id = a.id AND f.state = 'open'
		WHERE a.tenant_id = ?
		GROUP BY a.id
		ORDER BY COUNT(f.id) DESC
		LIMIT ?`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAssetSummaryRows(rows)
}

// ListFindingsFiltered returns findings with asset info, filtered by criteria.
func (db *DB) ListFindingsFiltered(tenantID int64, context, severity, assetIP, state string) ([]FindingRow, error) {
	query := `
		SELECT f.id, f.tenant_id, f.asset_id, f.scanner, f.scanner_finding_id, f.category,
			f.title, f.severity, f.evidence, f.raw_output,
			f.vulnerability_id, f.cve_id, f.cwe_id,
			f.cvss_base_score, f.cvss_base_vector, f.cvss_v4_score, f.cvss_v4_vector,
			f.epss_score, f.epss_percentile, f.in_kev, f.kev_due_date,
			f.exploit_available, f.exploit_maturity,
			f.port, f.protocol, f.service,
			f.fingerprint_hash, f.is_duplicate, f.duplicate_of_id,
			f.state, f.remediation_due_date, f.assigned_to,
			f.discovered_at, f.updated_at,
			a.ip_address, a.hostname, a.context
		FROM findings f
		JOIN assets a ON f.asset_id = a.id
		WHERE f.tenant_id = ?`
	args := []interface{}{tenantID}

	if context != "" {
		query += " AND a.context = ?"
		args = append(args, context)
	}
	if severity != "" {
		query += " AND f.severity = ?"
		args = append(args, severity)
	}
	if assetIP != "" {
		query += " AND a.ip_address = ?"
		args = append(args, assetIP)
	}
	if state != "" {
		query += " AND f.state = ?"
		args = append(args, state)
	}
	query += ` ORDER BY
		CASE f.severity
			WHEN 'critical' THEN 1
			WHEN 'high' THEN 2
			WHEN 'medium' THEN 3
			WHEN 'low' THEN 4
			ELSE 5
		END, f.discovered_at DESC`

	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []FindingRow
	for rows.Next() {
		var r FindingRow
		var inKEV, exploitAvail, isDuplicate int
		if err := rows.Scan(
			&r.Finding.ID, &r.Finding.TenantID, &r.Finding.AssetID,
			&r.Finding.Scanner, &r.Finding.ScannerFindingID, &r.Finding.Category,
			&r.Finding.Title, &r.Finding.Severity, &r.Finding.Evidence, &r.Finding.RawOutput,
			&r.Finding.VulnerabilityID, &r.Finding.CVEID, &r.Finding.CWEID,
			&r.Finding.CVSSBaseScore, &r.Finding.CVSSBaseVector,
			&r.Finding.CVSSv4Score, &r.Finding.CVSSv4Vector,
			&r.Finding.EPSSScore, &r.Finding.EPSSPercentile, &inKEV, &r.Finding.KEVDueDate,
			&exploitAvail, &r.Finding.ExploitMaturity,
			&r.Finding.Port, &r.Finding.Protocol, &r.Finding.Service,
			&r.Finding.FingerprintHash, &isDuplicate, &r.Finding.DuplicateOfID,
			&r.Finding.State, &r.Finding.RemediationDueDate, &r.Finding.AssignedTo,
			&r.Finding.DiscoveredAt, &r.Finding.UpdatedAt,
			&r.AssetIP, &r.AssetHostname, &r.AssetContext,
		); err != nil {
			return nil, err
		}
		r.Finding.InKEV = inKEV != 0
		r.Finding.ExploitAvail = exploitAvail != 0
		r.Finding.IsDuplicate = isDuplicate != 0
		list = append(list, r)
	}
	return list, rows.Err()
}

// GetComplianceStats gathers aggregated data for compliance reporting.
func (db *DB) GetComplianceStats(tenantID int64) (*ComplianceStats, error) {
	s := &ComplianceStats{}

	queries := []struct {
		dest  *int
		query string
	}{
		{&s.TotalAssets, `SELECT COUNT(*) FROM assets WHERE tenant_id = ?`},
		{&s.InternalAssets, `SELECT COUNT(*) FROM assets WHERE tenant_id = ? AND context = 'internal'`},
		{&s.ExternalAssets, `SELECT COUNT(*) FROM assets WHERE tenant_id = ? AND context = 'external'`},
		{&s.AssetsWithFindings, `SELECT COUNT(DISTINCT asset_id) FROM findings WHERE tenant_id = ?`},
		{&s.TotalSoftware, `SELECT COUNT(*) FROM software WHERE tenant_id = ?`},
		{&s.EOLSoftware, `SELECT COUNT(*) FROM software WHERE tenant_id = ? AND eol_date != '' AND eol_date < date('now')`},
		{&s.OpenCritical, `SELECT COUNT(*) FROM findings WHERE tenant_id = ? AND state = 'open' AND severity = 'critical'`},
		{&s.OpenHigh, `SELECT COUNT(*) FROM findings WHERE tenant_id = ? AND state = 'open' AND severity = 'high'`},
		{&s.KEVOpenFindings, `SELECT COUNT(*) FROM findings WHERE tenant_id = ? AND state = 'open' AND in_kev = 1`},
		{&s.UnassignedCritHigh, `SELECT COUNT(*) FROM findings WHERE tenant_id = ? AND state = 'open' AND (severity = 'critical' OR severity = 'high') AND assigned_to = ''`},
	}

	for _, q := range queries {
		if err := db.conn.QueryRow(q.query, tenantID).Scan(q.dest); err != nil {
			return nil, fmt.Errorf("compliance stats query failed: %w", err)
		}
	}

	// External/internet-facing critical+high (join query)
	if err := db.conn.QueryRow(`
		SELECT COUNT(*) FROM findings f
		JOIN assets a ON f.asset_id = a.id
		WHERE f.tenant_id = ? AND f.state = 'open'
			AND (f.severity = 'critical' OR f.severity = 'high')
			AND (a.context = 'external' OR a.is_internet_facing = 1)`,
		tenantID).Scan(&s.ExternalCriticalHigh); err != nil {
		return nil, fmt.Errorf("compliance stats query failed: %w", err)
	}

	return s, nil
}

func scanAssetSummaryRows(rows interface {
	Next() bool
	Scan(...interface{}) error
	Err() error
}) ([]AssetSummaryRow, error) {
	var list []AssetSummaryRow
	for rows.Next() {
		var r AssetSummaryRow
		var isInternetFacing int
		if err := rows.Scan(
			&r.AssetID, &r.Context, &r.IPAddress, &r.Hostname,
			&r.OSFamily, &r.AssetType, &r.Criticality,
			&isInternetFacing, &r.LifecycleStatus,
			&r.Critical, &r.High, &r.Medium, &r.Low, &r.Info, &r.Total,
		); err != nil {
			return nil, err
		}
		r.IsInternetFacing = isInternetFacing != 0
		list = append(list, r)
	}
	return list, rows.Err()
}
