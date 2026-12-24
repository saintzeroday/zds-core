CREATE TABLE IF NOT EXISTS malcolm_batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id),
    asset_id INTEGER NOT NULL REFERENCES assets(id),
    report_sha256 TEXT NOT NULL,
    envelope BLOB NOT NULL,
    provenance TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    document_count INTEGER NOT NULL,
    alert_count INTEGER NOT NULL,
    UNIQUE(tenant_id, asset_id, report_sha256)
);
CREATE TABLE IF NOT EXISTS malcolm_documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id),
    asset_id INTEGER NOT NULL REFERENCES assets(id),
    source_index TEXT NOT NULL,
    document_id TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    normalized BLOB NOT NULL,
    finding_id INTEGER REFERENCES findings(id),
    UNIQUE(tenant_id, asset_id, source_index, document_id)
);
CREATE TABLE IF NOT EXISTS malcolm_batch_documents (
    batch_id INTEGER NOT NULL REFERENCES malcolm_batches(id),
    document_id INTEGER NOT NULL REFERENCES malcolm_documents(id),
    PRIMARY KEY(batch_id, document_id)
);
CREATE INDEX IF NOT EXISTS idx_malcolm_batches_tenant ON malcolm_batches(tenant_id,id);
