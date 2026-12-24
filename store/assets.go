package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// InsertAsset inserts a new asset and returns its ID, defaulting the tenant to 1.
func (db *DB) InsertAsset(a *model.Asset) (int64, error) {
	return insertAsset(db.conn, a)
}

func insertAsset(conn findingSQL, a *model.Asset) (int64, error) {
	if a.TenantID == 0 {
		a.TenantID = 1
	}
	res, err := conn.Exec(`
		INSERT INTO assets (tenant_id, context, ip_address, mac_address, hostname, fqdn,
			environment, domain_name, os_family, os_version, os_build,
			asset_type, criticality, is_internet_facing, network_zone,
			eol_date, lifecycle_status, warranty_expiry,
			in_scope_cmmc, asset_category,
			agent_installed, agent_version, agent_last_heartbeat,
			last_authenticated_scan, credentialed_scan, tags,
			first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
			?, ?, ?, ?,
			?, ?, ?,
			?, ?,
			?, ?, ?,
			?, ?, ?,
			?, ?)`,
		a.TenantID, a.Context, a.IPAddress, a.MACAddress, a.Hostname, a.FQDN,
		a.Environment, a.DomainName, a.OSFamily, a.OSVersion, a.OSBuild,
		a.AssetType, a.Criticality, boolToInt(a.IsInternetFacing), a.NetworkZone,
		a.EOLDate, a.LifecycleStatus, a.WarrantyExpiry,
		boolToInt(a.InScopeCMMC), a.AssetCategory,
		boolToInt(a.AgentInstalled), a.AgentVersion, a.AgentLastHeartbeat,
		a.LastAuthenticatedScan, boolToInt(a.CredentialedScan), a.Tags,
		a.FirstSeen, a.LastSeen,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetAsset returns the asset with the given ID, optionally scoped to a tenant.
func (db *DB) GetAsset(id int64, tenantID ...int64) (*model.Asset, error) {
	a := &model.Asset{}
	var isInternetFacing, inScopeCMMC, agentInstalled, credentialedScan int
	query := `
		SELECT id, tenant_id, context, ip_address, mac_address, hostname, fqdn,
			environment, domain_name, os_family, os_version, os_build,
			asset_type, criticality, is_internet_facing, network_zone,
			eol_date, lifecycle_status, warranty_expiry,
			in_scope_cmmc, asset_category,
			agent_installed, agent_version, agent_last_heartbeat,
			last_authenticated_scan, credentialed_scan, tags,
			first_seen, last_seen
		FROM assets WHERE id = ?`
	args := []interface{}{id}
	if len(tenantID) > 0 && tenantID[0] != 0 {
		query += " AND tenant_id = ?"
		args = append(args, tenantID[0])
	}
	err := db.conn.QueryRow(query, args...,
	).Scan(&a.ID, &a.TenantID, &a.Context, &a.IPAddress, &a.MACAddress, &a.Hostname, &a.FQDN,
		&a.Environment, &a.DomainName, &a.OSFamily, &a.OSVersion, &a.OSBuild,
		&a.AssetType, &a.Criticality, &isInternetFacing, &a.NetworkZone,
		&a.EOLDate, &a.LifecycleStatus, &a.WarrantyExpiry,
		&inScopeCMMC, &a.AssetCategory,
		&agentInstalled, &a.AgentVersion, &a.AgentLastHeartbeat,
		&a.LastAuthenticatedScan, &credentialedScan, &a.Tags,
		&a.FirstSeen, &a.LastSeen)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.IsInternetFacing = isInternetFacing != 0
	a.InScopeCMMC = inScopeCMMC != 0
	a.AgentInstalled = agentInstalled != 0
	a.CredentialedScan = credentialedScan != 0
	return a, nil
}

// GetAssetByIP returns the asset matching the given context (internal/external) and IP, optionally scoped to a tenant.
func (db *DB) GetAssetByIP(context, ip string, tenantID ...int64) (*model.Asset, error) {
	a := &model.Asset{}
	var isInternetFacing, inScopeCMMC, agentInstalled, credentialedScan int
	query := `
		SELECT id, tenant_id, context, ip_address, mac_address, hostname, fqdn,
			environment, domain_name, os_family, os_version, os_build,
			asset_type, criticality, is_internet_facing, network_zone,
			eol_date, lifecycle_status, warranty_expiry,
			in_scope_cmmc, asset_category,
			agent_installed, agent_version, agent_last_heartbeat,
			last_authenticated_scan, credentialed_scan, tags,
			first_seen, last_seen
		FROM assets WHERE context = ? AND ip_address = ?`
	args := []interface{}{context, ip}
	if len(tenantID) > 0 && tenantID[0] != 0 {
		query += " AND tenant_id = ?"
		args = append(args, tenantID[0])
	}
	err := db.conn.QueryRow(query, args...,
	).Scan(&a.ID, &a.TenantID, &a.Context, &a.IPAddress, &a.MACAddress, &a.Hostname, &a.FQDN,
		&a.Environment, &a.DomainName, &a.OSFamily, &a.OSVersion, &a.OSBuild,
		&a.AssetType, &a.Criticality, &isInternetFacing, &a.NetworkZone,
		&a.EOLDate, &a.LifecycleStatus, &a.WarrantyExpiry,
		&inScopeCMMC, &a.AssetCategory,
		&agentInstalled, &a.AgentVersion, &a.AgentLastHeartbeat,
		&a.LastAuthenticatedScan, &credentialedScan, &a.Tags,
		&a.FirstSeen, &a.LastSeen)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.IsInternetFacing = isInternetFacing != 0
	a.InScopeCMMC = inScopeCMMC != 0
	a.AgentInstalled = agentInstalled != 0
	a.CredentialedScan = credentialedScan != 0
	return a, nil
}

// GetAssetIDsByIP returns the IDs of assets from a single tenant for the
// supplied addresses. Addresses are queried in bounded batches to avoid
// per-host lookup fan-out and SQLite bind-variable limits.
func (db *DB) GetAssetIDsByIP(context string, ips []string, tenantID int64) (map[string]int64, error) {
	result := make(map[string]int64, len(ips))
	if len(ips) == 0 {
		return result, nil
	}
	if tenantID <= 0 {
		return nil, fmt.Errorf("tenant ID must be positive")
	}
	unique := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		unique = append(unique, ip)
	}
	for start := 0; start < len(unique); start += 500 {
		end := min(start+500, len(unique))
		placeholders := strings.TrimSuffix(strings.Repeat("?,", end-start), ",")
		args := make([]any, 0, end-start+2)
		args = append(args, context, tenantID)
		for _, ip := range unique[start:end] {
			args = append(args, ip)
		}
		rows, err := db.conn.Query(`SELECT ip_address, id FROM assets WHERE context = ? AND tenant_id = ? AND ip_address IN (`+placeholders+")", args...)
		if err != nil {
			return nil, fmt.Errorf("query tenant assets: %w", err)
		}
		for rows.Next() {
			var ip string
			var id int64
			if err := rows.Scan(&ip, &id); err != nil {
				rows.Close()
				return nil, fmt.Errorf("scan tenant asset: %w", err)
			}
			result[ip] = id
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("iterate tenant assets: %w", err)
		}
		if err := rows.Close(); err != nil {
			return nil, fmt.Errorf("close tenant assets: %w", err)
		}
	}
	return result, nil
}

// ListAssets returns all assets for the given context (internal/external), optionally scoped to a tenant.
func (db *DB) ListAssets(context string, tenantID ...int64) ([]model.Asset, error) {
	query := `
		SELECT id, tenant_id, context, ip_address, mac_address, hostname, fqdn,
			environment, domain_name, os_family, os_version, os_build,
			asset_type, criticality, is_internet_facing, network_zone,
			eol_date, lifecycle_status, warranty_expiry,
			in_scope_cmmc, asset_category,
			agent_installed, agent_version, agent_last_heartbeat,
			last_authenticated_scan, credentialed_scan, tags,
			first_seen, last_seen
		FROM assets WHERE context = ?`
	args := []interface{}{context}
	if len(tenantID) > 0 && tenantID[0] != 0 {
		query += " AND tenant_id = ?"
		args = append(args, tenantID[0])
	}
	query += " ORDER BY ip_address"
	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var assets []model.Asset
	for rows.Next() {
		var a model.Asset
		var isInternetFacing, inScopeCMMC, agentInstalled, credentialedScan int
		if err := rows.Scan(&a.ID, &a.TenantID, &a.Context, &a.IPAddress, &a.MACAddress,
			&a.Hostname, &a.FQDN, &a.Environment, &a.DomainName,
			&a.OSFamily, &a.OSVersion, &a.OSBuild,
			&a.AssetType, &a.Criticality, &isInternetFacing, &a.NetworkZone,
			&a.EOLDate, &a.LifecycleStatus, &a.WarrantyExpiry,
			&inScopeCMMC, &a.AssetCategory,
			&agentInstalled, &a.AgentVersion, &a.AgentLastHeartbeat,
			&a.LastAuthenticatedScan, &credentialedScan, &a.Tags,
			&a.FirstSeen, &a.LastSeen); err != nil {
			return nil, err
		}
		a.IsInternetFacing = isInternetFacing != 0
		a.InScopeCMMC = inScopeCMMC != 0
		a.AgentInstalled = agentInstalled != 0
		a.CredentialedScan = credentialedScan != 0
		assets = append(assets, a)
	}
	return assets, rows.Err()
}

// UpdateLastSeen sets the last-seen timestamp for the asset matching the given context and IP.
func (db *DB) UpdateLastSeen(context, ip string, t time.Time, tenantID ...int64) error {
	tid := int64(1)
	if len(tenantID) > 0 {
		tid = tenantID[0]
	}
	_, err := db.conn.Exec(`
		UPDATE assets SET last_seen = ? WHERE context = ? AND ip_address = ? AND tenant_id = ?`,
		t, context, ip, tid)
	return err
}

// UpdateAssetEnrichment updates the hostname, FQDN, environment, domain, and OS details for the asset matching the given context and IP.
func (db *DB) UpdateAssetEnrichment(context, ip string, hostname, fqdn, environment, domainName, osFamily, osVersion, osBuild string, tenantID ...int64) error {
	tid := int64(1)
	if len(tenantID) > 0 {
		tid = tenantID[0]
	}
	_, err := db.conn.Exec(`
		UPDATE assets SET
			hostname = CASE WHEN ? != '' THEN ? ELSE hostname END,
			fqdn = ?,
			environment = ?,
			domain_name = ?,
			os_family = ?,
			os_version = ?,
			os_build = ?,
			last_seen = ?
		WHERE context = ? AND ip_address = ? AND tenant_id = ?`,
		hostname, hostname, fqdn, environment, domainName, osFamily, osVersion, osBuild,
		time.Now(), context, ip, tid)
	return err
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// MarkAssetAuthenticated records a completed credentialed collection, separately
// from passive/EDR enrichment which must not imply a credentialed scan.
func (db *DB) MarkAssetAuthenticated(assetID, tenantID int64, scannedAt time.Time) error {
	if scannedAt.IsZero() {
		return fmt.Errorf("authenticated scan time is required")
	}
	result, err := db.conn.Exec(`UPDATE assets SET credentialed_scan = 1, last_authenticated_scan = ? WHERE id = ? AND tenant_id = ?`, scannedAt, assetID, tenantID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return fmt.Errorf("authenticated scan asset not found in tenant")
	}
	return nil
}
