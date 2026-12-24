package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/saintzeroday/zds-core/intelligence"
)

// SnapshotEASM captures only the selected tenant's existing asset. A repeated
// identical record is a no-op. Snapshot and existing Core audit commit together.
func (db *DB) SnapshotEASM(ctx context.Context, tenant, asset int64, actor string) (intelligence.SnapshotMeta, bool, error) {
	var meta intelligence.SnapshotMeta
	if tenant <= 0 || asset <= 0 || actor == "" || len(actor) > 128 {
		return meta, false, intelligence.ErrInvalid
	}
	db.upsertMu.Lock()
	defer db.upsertMu.Unlock()
	a, err := db.GetExternalAsset(asset, tenant)
	if err != nil {
		return meta, false, err
	}
	if a == nil {
		return meta, false, intelligence.ErrNotFound
	}
	if err = ctx.Err(); err != nil {
		return meta, false, err
	}
	now := time.Now().UTC()
	g, hash, err := intelligence.ProjectEASM(*a, now)
	if err != nil {
		return meta, false, err
	}
	meta = intelligence.SnapshotMeta{ID: intelligence.StableID(strconv.FormatInt(asset, 10), hash, intelligence.ParserVersion), AssetID: asset, ImportedAt: now, SourceHash: hash}
	// Version participates in deduplication so a future parser can be admitted
	// explicitly without mutating historical observations.
	hash = intelligence.Hash([]byte(hash + intelligence.ParserVersion))
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return meta, false, err
	}
	defer tx.Rollback()
	var existing string
	err = tx.QueryRowContext(ctx, `SELECT graph_json FROM intelligence_snapshots WHERE tenant_id=? AND asset_id=? AND source_hash=?`, tenant, asset, hash).Scan(&existing)
	if err == nil {
		var old intelligence.Graph
		if json.Unmarshal([]byte(existing), &old) != nil || len(old.Snapshots) != 1 {
			return meta, false, intelligence.ErrInvalid
		}
		return old.Snapshots[0], false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return meta, false, err
	}
	var assetCount, tenantCount int
	if err = tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(CASE WHEN asset_id=? THEN 1 ELSE 0 END),0) FROM intelligence_snapshots WHERE tenant_id=?`, asset, tenant).Scan(&tenantCount, &assetCount); err != nil {
		return meta, false, err
	}
	if assetCount >= 16 || tenantCount >= 256 {
		return meta, false, intelligence.ErrBudget
	}
	g.Snapshots = []intelligence.SnapshotMeta{meta}
	payload, err := json.Marshal(g)
	if err != nil {
		return meta, false, err
	}
	if len(payload) > 2<<20 {
		return meta, false, intelligence.ErrBudget
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO intelligence_snapshots VALUES(?,?,?,?,?,?,?)`, tenant, asset, meta.ID, hash, now.Format(time.RFC3339Nano), actor, string(payload))
	if err != nil {
		return meta, false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_events(tenant_id,action,user_id,resource,resource_id,detail,success,metadata) VALUES(?,?,?,?,?,?,?,?)`, tenant, "intelligence.snapshot", actor, "easm_asset", strconv.FormatInt(asset, 10), "saved evidence graph; no external requests", true, `{"snapshot_id":"`+meta.ID+`"}`)
	if err != nil {
		return meta, false, err
	}
	if err = tx.Commit(); err != nil {
		return meta, false, err
	}
	return meta, true, nil
}

func (db *DB) EASMIntelligence(ctx context.Context, tenant, asset int64, snapshot string) (intelligence.Graph, error) {
	if tenant <= 0 || asset <= 0 || len(snapshot) > 64 {
		return intelligence.Graph{}, intelligence.ErrInvalid
	}
	q := `SELECT graph_json FROM intelligence_snapshots WHERE tenant_id=? AND asset_id=?`
	args := []any{tenant, asset}
	if snapshot != "" {
		q += ` AND id=?`
		args = append(args, snapshot)
	}
	q += ` ORDER BY imported_at,id LIMIT 16`
	rows, err := db.conn.QueryContext(ctx, q, args...)
	if err != nil {
		return intelligence.Graph{}, err
	}
	defer rows.Close()
	var graphs []intelligence.Graph
	for rows.Next() {
		var payload string
		var g intelligence.Graph
		if err = rows.Scan(&payload); err != nil {
			return g, err
		}
		if err = json.Unmarshal([]byte(payload), &g); err != nil {
			return g, err
		}
		graphs = append(graphs, g)
	}
	if err = rows.Err(); err != nil {
		return intelligence.Graph{}, err
	}
	if len(graphs) == 0 {
		return intelligence.Graph{}, intelligence.ErrNotFound
	}
	return intelligence.Merge(graphs), nil
}
