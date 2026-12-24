-- Local untrusted exported configuration assessments, separate from findings.
CREATE TABLE network_assessments (
 id INTEGER PRIMARY KEY,
 tenant_id INTEGER NOT NULL REFERENCES tenants(id),
 asset_id INTEGER NOT NULL REFERENCES assets(id),
 report_sha256 TEXT NOT NULL CHECK(length(report_sha256) = 64),
 envelope BLOB NOT NULL CHECK(length(envelope) BETWEEN 1 AND 4194304),
 engine TEXT NOT NULL,
 provenance TEXT NOT NULL,
 imported_at TEXT NOT NULL,
 finding_ids TEXT NOT NULL DEFAULT '[]',
 UNIQUE(tenant_id, asset_id, report_sha256)
);
