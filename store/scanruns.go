package store

import (
	"database/sql"
	"fmt"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/model"
)

// InsertScanRun inserts a new scan run and returns its ID.
func (db *DB) InsertScanRun(sr *model.ScanRun) (int64, error) {
	if sr.TenantID == 0 {
		sr.TenantID = 1
	}
	res, err := db.conn.Exec(`
		INSERT INTO scan_runs (tenant_id, tool, target, start_time, end_time, status, artifact_paths, merkle_root)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		sr.TenantID, sr.Tool, sr.Target, sr.StartTime, sr.EndTime, sr.Status, sr.ArtifactPaths, sr.MerkleRoot,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateScanRun persists changes to an existing scan run.
func (db *DB) UpdateScanRun(sr *model.ScanRun) error {
	_, err := db.conn.Exec(`
		UPDATE scan_runs SET end_time = ?, status = ?, artifact_paths = ?
		WHERE id = ?`,
		sr.EndTime, sr.Status, sr.ArtifactPaths, sr.ID)
	return err
}

// GetScanRun returns the scan run with the given ID, scoped to tenantID; returns
// nil if not found or owned by another tenant.
func (db *DB) GetScanRun(id, tenantID int64) (*model.ScanRun, error) {
	sr := &model.ScanRun{}
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, tool, target, start_time, end_time, status, artifact_paths, merkle_root
		FROM scan_runs WHERE id = ? AND tenant_id = ?`, id, tenantID,
	).Scan(&sr.ID, &sr.TenantID, &sr.Tool, &sr.Target, &sr.StartTime, &sr.EndTime, &sr.Status,
		&sr.ArtifactPaths, &sr.MerkleRoot)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return sr, nil
}

// ListScanRuns returns scan runs, ordered by start_time descending.
func (db *DB) ListScanRuns(tenantID ...int64) ([]model.ScanRun, error) {
	query := `SELECT id, tenant_id, tool, target, start_time, end_time, status, artifact_paths, merkle_root
		FROM scan_runs`
	var args []interface{}
	if len(tenantID) > 0 && tenantID[0] != 0 {
		query += " WHERE tenant_id = ?"
		args = append(args, tenantID[0])
	}
	query += " ORDER BY start_time DESC"
	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var runs []model.ScanRun
	for rows.Next() {
		var sr model.ScanRun
		if err := rows.Scan(&sr.ID, &sr.TenantID, &sr.Tool, &sr.Target, &sr.StartTime, &sr.EndTime,
			&sr.Status, &sr.ArtifactPaths, &sr.MerkleRoot); err != nil {
			return nil, err
		}
		runs = append(runs, sr)
	}
	return runs, rows.Err()
}

// GetScanMerkleRoot reads the merkle_root from a scan run.
func (db *DB) GetScanMerkleRoot(scanID int64) (string, error) {
	var root string
	err := db.conn.QueryRow(`SELECT merkle_root FROM scan_runs WHERE id = ?`, scanID).Scan(&root)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return root, err
}

// SetScanMerkleRoot updates the merkle_root on a scan run.
func (db *DB) SetScanMerkleRoot(scanID int64, root string) error {
	if _, err := db.conn.Exec(`UPDATE scan_runs SET merkle_root = ? WHERE id = ?`, root, scanID); err != nil {
		return err
	}
	// Anchor the scan's Merkle root into the tamper-evidence ledger. The root
	// already commits to every finding in the scan, so one anchor proves the whole
	// result set is untampered (best-effort; only the hash is stored).
	_ = chain.Default.Append(fmt.Sprintf("scan:%d", scanID), chain.RecordBackup,
		chain.Hash([]byte(root)), "", 0)
	return nil
}
