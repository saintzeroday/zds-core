package store

import (
	"database/sql"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// InsertBackup inserts a new backup entry and returns its ID.
func (db *DB) InsertBackup(b *model.BackupEntry) (int64, error) {
	if b.TenantID == 0 {
		b.TenantID = 1
	}
	now := time.Now()
	res, err := db.conn.Exec(`
		INSERT INTO backup_entries (
			tenant_id, scan_run_id, backup_type, status,
			finding_count, data_json,
			content_hash, previous_hash, hmac_signature, merkle_root,
			immutable, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		b.TenantID, b.ScanRunID, b.BackupType, b.Status,
		b.FindingCount, b.DataJSON,
		b.ContentHash, b.PreviousHash, b.HMACSignature, b.MerkleRoot,
		boolToInt(b.Immutable), now,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	b.ID = id
	b.CreatedAt = now
	return id, nil
}

// GetBackup returns a single backup entry by ID, scoped to tenantID; returns nil
// if not found or owned by another tenant.
func (db *DB) GetBackup(id, tenantID int64) (*model.BackupEntry, error) {
	b := &model.BackupEntry{}
	var immutable int
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, scan_run_id, backup_type, status,
			finding_count, data_json,
			content_hash, previous_hash, hmac_signature, merkle_root,
			immutable, created_at, verified_at
		FROM backup_entries WHERE id = ? AND tenant_id = ?`, id, tenantID,
	).Scan(&b.ID, &b.TenantID, &b.ScanRunID, &b.BackupType, &b.Status,
		&b.FindingCount, &b.DataJSON,
		&b.ContentHash, &b.PreviousHash, &b.HMACSignature, &b.MerkleRoot,
		&immutable, &b.CreatedAt, &b.VerifiedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b.Immutable = immutable != 0
	return b, nil
}

// ListBackups returns all backup entries for a given tenant ordered by ID.
func (db *DB) ListBackups(tenantID int64) ([]model.BackupEntry, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, scan_run_id, backup_type, status,
			finding_count, data_json,
			content_hash, previous_hash, hmac_signature, merkle_root,
			immutable, created_at, verified_at
		FROM backup_entries WHERE tenant_id = ? ORDER BY id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanBackups(rows)
}

// GetLastBackup returns the most recent backup entry for a tenant.
func (db *DB) GetLastBackup(tenantID int64) (*model.BackupEntry, error) {
	b := &model.BackupEntry{}
	var immutable int
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, scan_run_id, backup_type, status,
			finding_count, data_json,
			content_hash, previous_hash, hmac_signature, merkle_root,
			immutable, created_at, verified_at
		FROM backup_entries WHERE tenant_id = ?
		ORDER BY id DESC LIMIT 1`, tenantID,
	).Scan(&b.ID, &b.TenantID, &b.ScanRunID, &b.BackupType, &b.Status,
		&b.FindingCount, &b.DataJSON,
		&b.ContentHash, &b.PreviousHash, &b.HMACSignature, &b.MerkleRoot,
		&immutable, &b.CreatedAt, &b.VerifiedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b.Immutable = immutable != 0
	return b, nil
}

func scanBackups(rows *sql.Rows) ([]model.BackupEntry, error) {
	var entries []model.BackupEntry
	for rows.Next() {
		var b model.BackupEntry
		var immutable int
		if err := rows.Scan(
			&b.ID, &b.TenantID, &b.ScanRunID, &b.BackupType, &b.Status,
			&b.FindingCount, &b.DataJSON,
			&b.ContentHash, &b.PreviousHash, &b.HMACSignature, &b.MerkleRoot,
			&immutable, &b.CreatedAt, &b.VerifiedAt,
		); err != nil {
			return nil, err
		}
		b.Immutable = immutable != 0
		entries = append(entries, b)
	}
	return entries, rows.Err()
}
