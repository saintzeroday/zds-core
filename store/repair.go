package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/saintzeroday/zds-core/model"
)

const migrationV36 = `
CREATE TABLE repair_runs (
 tenant_id INTEGER NOT NULL REFERENCES tenants(id),
 run_id TEXT NOT NULL,
 revision INTEGER NOT NULL,
 state_json TEXT NOT NULL,
 state_sha256 TEXT NOT NULL,
 pause_requested INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY (tenant_id, run_id)
);
CREATE TABLE repair_events (
 tenant_id INTEGER NOT NULL,
 run_id TEXT NOT NULL,
 revision INTEGER NOT NULL,
 status TEXT NOT NULL,
 state_sha256 TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY (tenant_id, run_id, revision),
 FOREIGN KEY (tenant_id, run_id) REFERENCES repair_runs(tenant_id, run_id)
);`

func repairBytes(r *model.RepairRun) ([]byte, string, error) {
	b, err := json.Marshal(r)
	if err != nil || len(b) > 8<<20 {
		return nil, "", fmt.Errorf("repair state exceeds limit")
	}
	h := sha256.Sum256(b)
	return b, hex.EncodeToString(h[:]), nil
}

// SaveRepairRun changes state and its content-free event atomically. expected=-1
// creates a new run exclusively. All later writes compare the exact revision.
func (db *DB) SaveRepairRun(ctx context.Context, r *model.RepairRun, expected int) error {
	if r.Contract.TenantID < 1 || r.Contract.ID == "" || r.Revision != expected+1 {
		return fmt.Errorf("invalid repair revision")
	}
	b, hash, err := repairBytes(r)
	if err != nil {
		return err
	}
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if expected == -1 {
		_, err = tx.ExecContext(ctx, `INSERT INTO repair_runs(tenant_id,run_id,revision,state_json,state_sha256) VALUES(?,?,?,?,?)`, r.Contract.TenantID, r.Contract.ID, r.Revision, string(b), hash)
	} else {
		result, e := tx.ExecContext(ctx, `UPDATE repair_runs SET revision=?,state_json=?,state_sha256=? WHERE tenant_id=? AND run_id=? AND revision=?`, r.Revision, string(b), hash, r.Contract.TenantID, r.Contract.ID, expected)
		err = e
		if err == nil {
			n, e := result.RowsAffected()
			if e != nil {
				err = e
			} else if n != 1 {
				err = fmt.Errorf("repair revision conflict")
			}
		}
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO repair_events(tenant_id,run_id,revision,status,state_sha256) VALUES(?,?,?,?,?)`, r.Contract.TenantID, r.Contract.ID, r.Revision, r.Status, hash)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (db *DB) LoadRepairRun(ctx context.Context, tenant int64, id string) (*model.RepairRun, error) {
	var b, hash string
	var revision int
	var paused bool
	err := db.conn.QueryRowContext(ctx, `SELECT state_json,state_sha256,revision,pause_requested FROM repair_runs WHERE tenant_id=? AND run_id=?`, tenant, id).Scan(&b, &hash, &revision, &paused)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(b))
	if len(b) > 8<<20 || hex.EncodeToString(sum[:]) != hash {
		return nil, fmt.Errorf("repair state integrity failure")
	}
	var r model.RepairRun
	if err = json.Unmarshal([]byte(b), &r); err != nil {
		return nil, err
	}
	if r.Contract.TenantID != tenant || r.Contract.ID != id || r.Revision != revision {
		return nil, fmt.Errorf("repair identity mismatch")
	}
	r.PauseRequested = paused
	return &r, nil
}

// Pause is independent of the long-running controller lock, so another CLI can
// stop an active sandbox. A crash cannot silently clear this durable request.
func (db *DB) SetRepairPause(ctx context.Context, tenant int64, id string, paused bool) error {
	r, err := db.conn.ExecContext(ctx, `UPDATE repair_runs SET pause_requested=? WHERE tenant_id=? AND run_id=?`, paused, tenant, id)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("repair run not found")
	}
	return nil
}
func (db *DB) RepairPaused(ctx context.Context, tenant int64, id string) (bool, error) {
	var paused bool
	err := db.conn.QueryRowContext(ctx, `SELECT pause_requested FROM repair_runs WHERE tenant_id=? AND run_id=?`, tenant, id).Scan(&paused)
	return paused, err
}
