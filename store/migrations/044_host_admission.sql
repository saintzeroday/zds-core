-- Global host capacity is shared across tenants; reservations retain provenance.
-- Policy is immutable through the public API. Changes require drained review.
CREATE TABLE IF NOT EXISTS execution_hosts (
    host_id TEXT PRIMARY KEY,
    authority_id TEXT NOT NULL,
    lock_directory TEXT NOT NULL,
    lock_identity TEXT NOT NULL,
    database_path TEXT NOT NULL,
    database_identity TEXT NOT NULL,
    cpus INTEGER NOT NULL CHECK (cpus > 0),
    memory_mib INTEGER NOT NULL CHECK (memory_mib > 0),
    workspace_mib INTEGER NOT NULL CHECK (workspace_mib > 0),
    tasks INTEGER NOT NULL CHECK (tasks > 0)
);
CREATE TABLE IF NOT EXISTS execution_host_reservations (
    reservation_id TEXT PRIMARY KEY,
    lock_identity TEXT NOT NULL,
    host_id TEXT NOT NULL REFERENCES execution_hosts(host_id),
    tenant_id INTEGER NOT NULL,
    task_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    cpus INTEGER NOT NULL CHECK (cpus > 0),
    memory_mib INTEGER NOT NULL CHECK (memory_mib > 0),
    workspace_mib INTEGER NOT NULL CHECK (workspace_mib > 0),
    environment TEXT NOT NULL DEFAULT '',
    environment_backend TEXT NOT NULL DEFAULT '',
    environment_id TEXT NOT NULL DEFAULT '',
    identity_confirmed INTEGER NOT NULL DEFAULT 0 CHECK(identity_confirmed IN (0,1)),
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS execution_host_reservations_host ON execution_host_reservations(host_id);

-- One active owner per exact runtime identity, across tenants and requests.
CREATE UNIQUE INDEX IF NOT EXISTS execution_host_environment_owner
ON execution_host_reservations(host_id,environment_backend,environment_id)
WHERE environment_id!='';
