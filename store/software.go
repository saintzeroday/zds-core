package store

import (
	"database/sql"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// InsertSoftware inserts a software record and returns its ID.
func (db *DB) InsertSoftware(s *model.Software) (int64, error) {
	return insertSoftware(db.conn, s)
}

func insertSoftware(conn findingSQL, s *model.Software) (int64, error) {
	if s.TenantID == 0 {
		s.TenantID = 1
	}
	now := time.Now()
	res, err := conn.Exec(`
		INSERT INTO software (tenant_id, asset_id, name, vendor, version,
			version_normalized, cpe23, purl, software_type,
			eol_date, eol_extended_date,
			first_seen_at, last_seen_at, source,
			created_at, updated_at)
		VALUES (?, ?, ?, ?, ?,
			?, ?, ?, ?,
			?, ?,
			?, ?, ?,
			?, ?)`,
		s.TenantID, s.AssetID, s.Name, s.Vendor, s.Version,
		s.VersionNormalized, s.CPE23, s.PURL, s.SoftwareType,
		s.EOLDate, s.EOLExtendedDate,
		s.FirstSeenAt, s.LastSeenAt, s.Source,
		now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpsertSoftware inserts or updates software by (asset_id, name, version).
// Returns the ID and whether it was newly created.
func (db *DB) UpsertSoftware(s *model.Software) (int64, bool, error) {
	// Serialize the read-then-write so concurrent upserts of the same
	// (asset, name, version) can't both miss the SELECT and double-insert.
	db.upsertMu.Lock()
	defer db.upsertMu.Unlock()
	return upsertSoftware(db.conn, s)
}

func upsertSoftware(conn findingSQL, s *model.Software) (int64, bool, error) {

	if s.TenantID == 0 {
		s.TenantID = 1
	}

	var existingID int64
	err := conn.QueryRow(`
		SELECT id FROM software WHERE asset_id = ? AND name = ? AND version = ?`,
		s.AssetID, s.Name, s.Version,
	).Scan(&existingID)

	if err == nil {
		now := time.Now()
		_, err = conn.Exec(`
			UPDATE software SET
				vendor = CASE WHEN ? != '' THEN ? ELSE vendor END,
				cpe23 = CASE WHEN ? != '' THEN ? ELSE cpe23 END,
				purl = CASE WHEN ? != '' THEN ? ELSE purl END,
				eol_date = CASE WHEN ? != '' THEN ? ELSE eol_date END,
				last_seen_at = ?,
				updated_at = ?
			WHERE id = ?`,
			s.Vendor, s.Vendor,
			s.CPE23, s.CPE23,
			s.PURL, s.PURL,
			s.EOLDate, s.EOLDate,
			now, now,
			existingID,
		)
		if err != nil {
			return 0, false, err
		}
		return existingID, false, nil
	}
	if err != sql.ErrNoRows {
		return 0, false, err
	}

	id, err := insertSoftware(conn, s)
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// ListSoftwareByAsset returns all software installed on an asset.
func (db *DB) ListSoftwareByAsset(assetID int64) ([]model.Software, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_id, name, vendor, version,
			version_normalized, cpe23, purl, software_type,
			eol_date, eol_extended_date,
			first_seen_at, last_seen_at, source,
			created_at, updated_at
		FROM software WHERE asset_id = ? ORDER BY name`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSoftwareRows(rows)
}

// ListSoftwareByTenant returns all software records for a tenant.
func (db *DB) ListSoftwareByTenant(tenantID int64) ([]model.Software, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_id, name, vendor, version,
			version_normalized, cpe23, purl, software_type,
			eol_date, eol_extended_date,
			first_seen_at, last_seen_at, source,
			created_at, updated_at
		FROM software WHERE tenant_id = ? ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSoftwareRows(rows)
}

// ListEOLSoftware returns all software past its end-of-life date.
func (db *DB) ListEOLSoftware(tenantID int64) ([]model.Software, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_id, name, vendor, version,
			version_normalized, cpe23, purl, software_type,
			eol_date, eol_extended_date,
			first_seen_at, last_seen_at, source,
			created_at, updated_at
		FROM software
		WHERE tenant_id = ? AND eol_date != '' AND eol_date < date('now')
		ORDER BY eol_date`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSoftwareRows(rows)
}

// UpdateSoftwareEOLDate sets the eol_date and eol_extended_date for a software record.
func (db *DB) UpdateSoftwareEOLDate(id int64, eolDate, eolExtDate string) error {
	now := time.Now()
	_, err := db.conn.Exec(`
		UPDATE software SET eol_date = ?, eol_extended_date = ?, updated_at = ?
		WHERE id = ?`,
		eolDate, eolExtDate, now, id)
	return err
}

// UpdateAssetLifecycleStatus sets the lifecycle_status for an asset.
func (db *DB) UpdateAssetLifecycleStatus(assetID int64, status string) error {
	_, err := db.conn.Exec(`
		UPDATE assets SET lifecycle_status = ? WHERE id = ?`,
		status, assetID)
	return err
}

// EOLSoftwareRow joins software with its host asset for EOL reporting.
type EOLSoftwareRow struct {
	SoftwareID       int64
	SoftwareName     string
	Version          string
	EOLDate          string
	EOLExtendedDate  string
	AssetID          int64
	AssetIP          string
	AssetHostname    string
	IsInternetFacing bool
}

// ListEOLSoftwareWithAssets returns EOL software joined with asset info.
// If tenantID is provided and non-zero, results are filtered by tenant.
func (db *DB) ListEOLSoftwareWithAssets(tenantID ...int64) ([]EOLSoftwareRow, error) {
	query := `
		SELECT s.id, s.name, s.version, s.eol_date, s.eol_extended_date,
			a.id, a.ip_address, a.hostname, a.is_internet_facing
		FROM software s
		JOIN assets a ON s.asset_id = a.id
		WHERE s.eol_date != '' AND s.eol_date < date('now')`
	var args []interface{}
	if len(tenantID) > 0 && tenantID[0] != 0 {
		query += " AND s.tenant_id = ?"
		args = append(args, tenantID[0])
	}
	query += " ORDER BY s.eol_date"
	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []EOLSoftwareRow
	for rows.Next() {
		var r EOLSoftwareRow
		var inetFacing int
		if err := rows.Scan(&r.SoftwareID, &r.SoftwareName, &r.Version,
			&r.EOLDate, &r.EOLExtendedDate,
			&r.AssetID, &r.AssetIP, &r.AssetHostname, &inetFacing,
		); err != nil {
			return nil, err
		}
		r.IsInternetFacing = inetFacing != 0
		list = append(list, r)
	}
	return list, rows.Err()
}

func scanSoftwareRows(rows *sql.Rows) ([]model.Software, error) {
	var list []model.Software
	for rows.Next() {
		var s model.Software
		if err := rows.Scan(
			&s.ID, &s.TenantID, &s.AssetID, &s.Name, &s.Vendor, &s.Version,
			&s.VersionNormalized, &s.CPE23, &s.PURL, &s.SoftwareType,
			&s.EOLDate, &s.EOLExtendedDate,
			&s.FirstSeenAt, &s.LastSeenAt, &s.Source,
			&s.CreatedAt, &s.UpdatedAt,
		); err != nil {
			return nil, err
		}
		list = append(list, s)
	}
	return list, rows.Err()
}
