
CREATE TABLE intelligence_snapshots (
 tenant_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, id TEXT NOT NULL,
 source_hash TEXT NOT NULL, imported_at TEXT NOT NULL, actor TEXT NOT NULL,
 graph_json TEXT NOT NULL CHECK(length(graph_json) <= 2097152),
 PRIMARY KEY(tenant_id,asset_id,id), UNIQUE(tenant_id,asset_id,source_hash)
);
CREATE TRIGGER intelligence_snapshot_immutable BEFORE UPDATE ON intelligence_snapshots
BEGIN SELECT RAISE(ABORT,'immutable intelligence snapshot'); END;
