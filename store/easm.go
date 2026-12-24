package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/saintzeroday/zds-core/easm"
)

// --- External Assets ---

// InsertExternalAsset inserts an external asset and returns its row ID.
func (db *DB) InsertExternalAsset(a *easm.ExternalAsset) (int64, error) {
	now := time.Now()
	if a.FirstSeen.IsZero() {
		a.FirstSeen = now
	}
	if a.LastSeen.IsZero() {
		a.LastSeen = now
	}
	riskFactors, _ := json.Marshal(a.RiskFactors)
	tags, _ := json.Marshal(a.Tags)

	res, err := db.conn.Exec(`
		INSERT INTO external_assets (
			tenant_id, asset_type, value, hostname, ip_address, port, protocol,
			service, version, source, risk_level, risk_score, risk_factors,
			first_seen, last_seen, is_new, linked_internal_asset_id,
			tls_version, cert_expiry, tags, shodan_data
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.TenantID, a.Type, a.Value, a.Hostname, a.IPAddress, a.Port, a.Protocol,
		a.Service, a.Version, a.Source, a.RiskLevel, a.RiskScore, string(riskFactors),
		a.FirstSeen, a.LastSeen, boolToInt(a.IsNew), a.LinkedInternalAssetID,
		a.TLSVersion, a.CertExpiry, string(tags), a.ShodanData,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetExternalAsset returns an external asset by ID, scoped to tenantID;
// returns nil if not found or owned by another tenant.
func (db *DB) GetExternalAsset(id, tenantID int64) (*easm.ExternalAsset, error) {
	var a easm.ExternalAsset
	var riskFactors, tags string
	var isNew int
	var certExpiry sql.NullTime

	err := db.conn.QueryRow(`
		SELECT id, tenant_id, asset_type, value, hostname, ip_address, port, protocol,
			service, version, source, risk_level, risk_score, risk_factors,
			first_seen, last_seen, is_new, linked_internal_asset_id,
			tls_version, cert_expiry, tags, shodan_data
		FROM external_assets WHERE id = ? AND tenant_id = ?`, id, tenantID).Scan(
		&a.ID, &a.TenantID, &a.Type, &a.Value, &a.Hostname, &a.IPAddress, &a.Port, &a.Protocol,
		&a.Service, &a.Version, &a.Source, &a.RiskLevel, &a.RiskScore, &riskFactors,
		&a.FirstSeen, &a.LastSeen, &isNew, &a.LinkedInternalAssetID,
		&a.TLSVersion, &certExpiry, &tags, &a.ShodanData,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.IsNew = isNew != 0
	if certExpiry.Valid {
		a.CertExpiry = &certExpiry.Time
	}
	_ = json.Unmarshal([]byte(riskFactors), &a.RiskFactors)
	_ = json.Unmarshal([]byte(tags), &a.Tags)
	return &a, nil
}

// ListExternalAssets returns all external assets for a tenant.
func (db *DB) ListExternalAssets(tenantID int64) ([]easm.ExternalAsset, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_type, value, hostname, ip_address, port, protocol,
			service, version, source, risk_level, risk_score, risk_factors,
			first_seen, last_seen, is_new, linked_internal_asset_id,
			tls_version, cert_expiry, tags, shodan_data
		FROM external_assets WHERE tenant_id = ? ORDER BY risk_score DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanExternalAssetRows(rows)
}

// ListExternalAssetsByType returns external assets filtered by type.
func (db *DB) ListExternalAssetsByType(tenantID int64, assetType string) ([]easm.ExternalAsset, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_type, value, hostname, ip_address, port, protocol,
			service, version, source, risk_level, risk_score, risk_factors,
			first_seen, last_seen, is_new, linked_internal_asset_id,
			tls_version, cert_expiry, tags, shodan_data
		FROM external_assets WHERE tenant_id = ? AND asset_type = ? ORDER BY risk_score DESC`,
		tenantID, assetType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanExternalAssetRows(rows)
}

// ListExternalAssetsByRisk returns external assets filtered by risk level.
func (db *DB) ListExternalAssetsByRisk(tenantID int64, riskLevel string) ([]easm.ExternalAsset, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_type, value, hostname, ip_address, port, protocol,
			service, version, source, risk_level, risk_score, risk_factors,
			first_seen, last_seen, is_new, linked_internal_asset_id,
			tls_version, cert_expiry, tags, shodan_data
		FROM external_assets WHERE tenant_id = ? AND risk_level = ? ORDER BY risk_score DESC`,
		tenantID, riskLevel)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanExternalAssetRows(rows)
}

// DeleteExternalAsset deletes an external asset by ID, scoped to tenantID;
// a no-op if not found or owned by another tenant.
func (db *DB) DeleteExternalAsset(id, tenantID int64) error {
	_, err := db.conn.Exec(`DELETE FROM external_assets WHERE id = ? AND tenant_id = ?`, id, tenantID)
	return err
}

// UpdateExternalAssetRisk updates the risk score, level, and factors for an asset,
// scoped to tenantID; a no-op if not found or owned by another tenant.
func (db *DB) UpdateExternalAssetRisk(id, tenantID int64, score int, level string, factors []string) error {
	riskFactors, _ := json.Marshal(factors)
	_, err := db.conn.Exec(`
		UPDATE external_assets SET risk_score = ?, risk_level = ?, risk_factors = ?
		WHERE id = ? AND tenant_id = ?`, score, level, string(riskFactors), id, tenantID)
	return err
}

// UpdateExternalAssetShodan updates an asset with Shodan enrichment data,
// scoped to tenantID; a no-op if not found or owned by another tenant.
// It sets the service, version, tags, shodan_data JSON, and bumps last_seen.
func (db *DB) UpdateExternalAssetShodan(id, tenantID int64, service, version, shodanData string, tags []string, riskScore int, riskLevel string, factors []string) error {
	tagsJSON, _ := json.Marshal(tags)
	factorsJSON, _ := json.Marshal(factors)
	_, err := db.conn.Exec(`
		UPDATE external_assets
		SET service = CASE WHEN ? != '' THEN ? ELSE service END,
			version = CASE WHEN ? != '' THEN ? ELSE version END,
			tags = ?,
			shodan_data = ?,
			risk_score = ?,
			risk_level = ?,
			risk_factors = ?,
			last_seen = CURRENT_TIMESTAMP
		WHERE id = ? AND tenant_id = ?`,
		service, service,
		version, version,
		string(tagsJSON), shodanData,
		riskScore, riskLevel, string(factorsJSON),
		id, tenantID)
	return err
}

func scanExternalAssetRows(rows *sql.Rows) ([]easm.ExternalAsset, error) {
	var assets []easm.ExternalAsset
	for rows.Next() {
		var a easm.ExternalAsset
		var riskFactors, tags string
		var isNew int
		var certExpiry sql.NullTime

		if err := rows.Scan(
			&a.ID, &a.TenantID, &a.Type, &a.Value, &a.Hostname, &a.IPAddress, &a.Port, &a.Protocol,
			&a.Service, &a.Version, &a.Source, &a.RiskLevel, &a.RiskScore, &riskFactors,
			&a.FirstSeen, &a.LastSeen, &isNew, &a.LinkedInternalAssetID,
			&a.TLSVersion, &certExpiry, &tags, &a.ShodanData,
		); err != nil {
			return nil, err
		}
		a.IsNew = isNew != 0
		if certExpiry.Valid {
			a.CertExpiry = &certExpiry.Time
		}
		_ = json.Unmarshal([]byte(riskFactors), &a.RiskFactors)
		_ = json.Unmarshal([]byte(tags), &a.Tags)
		assets = append(assets, a)
	}
	return assets, rows.Err()
}

// --- Certificates ---

// InsertCertificate inserts a certificate record and returns its row ID.
func (db *DB) InsertCertificate(cert *easm.Certificate) (int64, error) {
	if cert.DiscoveredAt.IsZero() {
		cert.DiscoveredAt = time.Now()
	}
	sans, _ := json.Marshal(cert.SANs)

	res, err := db.conn.Exec(`
		INSERT INTO easm_certificates (
			tenant_id, subject, issuer, sans, not_before, not_after,
			serial_number, is_expired, is_expiring_soon, is_weak_algorithm,
			source, discovered_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cert.TenantID, cert.Subject, cert.Issuer, string(sans),
		cert.NotBefore, cert.NotAfter, cert.SerialNumber,
		boolToInt(cert.IsExpired), boolToInt(cert.IsExpiringSoon), boolToInt(cert.IsWeakAlgorithm),
		cert.Source, cert.DiscoveredAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListCertificates returns all certificates for a tenant.
func (db *DB) ListCertificates(tenantID int64) ([]easm.Certificate, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, subject, issuer, sans, not_before, not_after,
			serial_number, is_expired, is_expiring_soon, is_weak_algorithm,
			source, discovered_at
		FROM easm_certificates WHERE tenant_id = ? ORDER BY not_after ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCertRows(rows)
}

// ExpiringCertificates returns certificates expiring within the given number of days.
func (db *DB) ExpiringCertificates(tenantID int64, withinDays int) ([]easm.Certificate, error) {
	deadline := time.Now().Add(time.Duration(withinDays) * 24 * time.Hour)
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, subject, issuer, sans, not_before, not_after,
			serial_number, is_expired, is_expiring_soon, is_weak_algorithm,
			source, discovered_at
		FROM easm_certificates
		WHERE tenant_id = ? AND not_after <= ? AND not_after >= CURRENT_TIMESTAMP
		ORDER BY not_after ASC`, tenantID, deadline)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCertRows(rows)
}

func scanCertRows(rows *sql.Rows) ([]easm.Certificate, error) {
	var certs []easm.Certificate
	for rows.Next() {
		var c easm.Certificate
		var sans string
		var expired, expiringSoon, weakAlgo int

		if err := rows.Scan(
			&c.ID, &c.TenantID, &c.Subject, &c.Issuer, &sans,
			&c.NotBefore, &c.NotAfter, &c.SerialNumber,
			&expired, &expiringSoon, &weakAlgo,
			&c.Source, &c.DiscoveredAt,
		); err != nil {
			return nil, err
		}
		c.IsExpired = expired != 0
		c.IsExpiringSoon = expiringSoon != 0
		c.IsWeakAlgorithm = weakAlgo != 0
		_ = json.Unmarshal([]byte(sans), &c.SANs)
		certs = append(certs, c)
	}
	return certs, rows.Err()
}

// --- Subdomains ---

// InsertSubdomain inserts a subdomain record and returns its row ID.
func (db *DB) InsertSubdomain(sub *easm.SubdomainRecord) (int64, error) {
	now := time.Now()
	if sub.FirstSeen.IsZero() {
		sub.FirstSeen = now
	}
	if sub.LastSeen.IsZero() {
		sub.LastSeen = now
	}

	res, err := db.conn.Exec(`
		INSERT INTO easm_subdomains (
			tenant_id, domain, subdomain, record_type, value, source,
			is_active, first_seen, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sub.TenantID, sub.Domain, sub.Subdomain, sub.RecordType,
		sub.Value, sub.Source, boolToInt(sub.IsActive),
		sub.FirstSeen, sub.LastSeen,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListSubdomains returns all subdomains for a tenant.
func (db *DB) ListSubdomains(tenantID int64) ([]easm.SubdomainRecord, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, domain, subdomain, record_type, value, source,
			is_active, first_seen, last_seen
		FROM easm_subdomains WHERE tenant_id = ? ORDER BY domain, subdomain`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSubdomainRows(rows)
}

// ListSubdomainsByDomain returns subdomains filtered by domain.
func (db *DB) ListSubdomainsByDomain(tenantID int64, domain string) ([]easm.SubdomainRecord, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, domain, subdomain, record_type, value, source,
			is_active, first_seen, last_seen
		FROM easm_subdomains WHERE tenant_id = ? AND domain = ? ORDER BY subdomain`,
		tenantID, domain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSubdomainRows(rows)
}

func scanSubdomainRows(rows *sql.Rows) ([]easm.SubdomainRecord, error) {
	var subs []easm.SubdomainRecord
	for rows.Next() {
		var s easm.SubdomainRecord
		var isActive int

		if err := rows.Scan(
			&s.ID, &s.TenantID, &s.Domain, &s.Subdomain, &s.RecordType,
			&s.Value, &s.Source, &isActive, &s.FirstSeen, &s.LastSeen,
		); err != nil {
			return nil, err
		}
		s.IsActive = isActive != 0
		subs = append(subs, s)
	}
	return subs, rows.Err()
}

// --- EASM Scans ---

// InsertEASMScan inserts a scan result record and returns its row ID.
func (db *DB) InsertEASMScan(scan *easm.ScanResult) (int64, error) {
	if scan.StartedAt.IsZero() {
		scan.StartedAt = time.Now()
	}
	res, err := db.conn.Exec(`
		INSERT INTO easm_scans (
			tenant_id, scan_type, target, status, assets_found,
			certs_found, subdomains_found, started_at, ended_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		scan.TenantID, scan.ScanType, scan.Target, scan.Status,
		scan.Assets, scan.Certs, scan.Subs, scan.StartedAt, scan.EndedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListEASMScans returns all EASM scans for a tenant.
func (db *DB) ListEASMScans(tenantID int64) ([]easm.ScanResult, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, scan_type, target, status, assets_found,
			certs_found, subdomains_found, started_at, ended_at
		FROM easm_scans WHERE tenant_id = ? ORDER BY started_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var scans []easm.ScanResult
	for rows.Next() {
		var s easm.ScanResult
		if err := rows.Scan(
			&s.ID, &s.TenantID, &s.ScanType, &s.Target, &s.Status,
			&s.Assets, &s.Certs, &s.Subs, &s.StartedAt, &s.EndedAt,
		); err != nil {
			return nil, err
		}
		scans = append(scans, s)
	}
	return scans, rows.Err()
}

// --- Stats ---

// AttackSurfaceStatsRow holds aggregate counts returned by ExternalAssetStats.
type AttackSurfaceStatsRow struct {
	TotalAssets     int
	NewAssets       int
	CriticalRisk    int
	HighRisk        int
	MediumRisk      int
	LowRisk         int
	InfoRisk        int
	TotalCerts      int
	ExpiredCerts    int
	ExpiringSoon    int
	TotalSubdomains int
}

// ExternalAssetStats returns aggregate attack surface metrics for a tenant.
func (db *DB) ExternalAssetStats(tenantID int64) (*AttackSurfaceStatsRow, error) {
	var s AttackSurfaceStatsRow

	err := db.conn.QueryRow(`
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN is_new = 1 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level = 'critical' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level = 'high' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level = 'medium' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level = 'low' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level = 'info' THEN 1 ELSE 0 END), 0)
		FROM external_assets WHERE tenant_id = ?`, tenantID).Scan(
		&s.TotalAssets, &s.NewAssets,
		&s.CriticalRisk, &s.HighRisk, &s.MediumRisk, &s.LowRisk, &s.InfoRisk,
	)
	if err != nil {
		return nil, err
	}

	err = db.conn.QueryRow(`
		SELECT COUNT(*),
			COALESCE(SUM(CASE WHEN is_expired = 1 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN is_expiring_soon = 1 THEN 1 ELSE 0 END), 0)
		FROM easm_certificates WHERE tenant_id = ?`, tenantID).Scan(
		&s.TotalCerts, &s.ExpiredCerts, &s.ExpiringSoon,
	)
	if err != nil {
		return nil, err
	}

	err = db.conn.QueryRow(`
		SELECT COUNT(*) FROM easm_subdomains WHERE tenant_id = ?`, tenantID).Scan(
		&s.TotalSubdomains,
	)
	if err != nil {
		return nil, err
	}

	return &s, nil
}
