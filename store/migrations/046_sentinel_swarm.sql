CREATE TABLE IF NOT EXISTS sentinel_bulletins (
    bulletin_id TEXT PRIMARY KEY,
    tenant_id INTEGER NOT NULL,
    epoch INTEGER NOT NULL,
    origin_agent_id TEXT NOT NULL,
    origin_hostname TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL,
    verdict TEXT NOT NULL,
    indicators_json TEXT NOT NULL,
    mitre_json TEXT NOT NULL DEFAULT '[]',
    summary TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    issued_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sentinel_bulletins_tenant_issued
    ON sentinel_bulletins(tenant_id, issued_at DESC);

CREATE TABLE IF NOT EXISTS sentinel_campaigns (
    campaign_id TEXT PRIMARY KEY,
    tenant_id INTEGER NOT NULL,
    indicator TEXT NOT NULL,
    affected_agents_json TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    authorization TEXT NOT NULL DEFAULT 'no_grant',
    proposed_actions_json TEXT NOT NULL DEFAULT '[]',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    decided_by TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sentinel_campaigns_tenant_status
    ON sentinel_campaigns(tenant_id, status, last_seen_at DESC);
