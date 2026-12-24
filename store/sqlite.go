// Package store provides the SQLite persistence layer for ZDS Core.
//
// The database uses WAL (Write-Ahead Logging) mode for better concurrent read
// performance and enables foreign key constraints. Schema is versioned through
// versioned migrations that are applied automatically on Open().
//
// Connection pool settings are tuned for SQLite's file-locking concurrency model:
//   - MaxOpenConns=5: limits concurrent writers to prevent lock contention
//   - MaxIdleConns=2: keeps a small pool warm without holding excess file handles
//   - ConnMaxLifetime=30min: recycles connections to release WAL checkpoints
//
// Multi-tenancy: all data tables include a tenant_id column (default=1 for
// single-instance mode). Queries filter by tenant_id to ensure isolation.
//
// Migration strategy: each migration is checked against schema_migrations before
// execution. Migrations use IF NOT EXISTS and ADD COLUMN to be idempotent.
// The vulnerability table is global (not per-tenant) since CVE data is shared.
package store

import (
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/pkg/secfile"
	_ "modernc.org/sqlite"
)

// DB wraps a sql.DB connection with ZDS-specific query methods.
// All CRUD operations are implemented as methods on DB in separate files
// (assets.go, findings.go, vulnerabilities.go, etc.).
type DB struct {
	conn *sql.DB
	// upsertMu serializes the read-then-write in UpsertFinding/UpsertSoftware so
	// two concurrent upserts of the same row can't both miss the SELECT and double-
	// insert (the dedup index is non-UNIQUE). Single writer process, so an
	// in-process mutex is sufficient and avoids a risky UNIQUE-index migration.
	upsertMu sync.Mutex
}

// Open creates a new database connection, enables WAL mode and foreign keys,
// configures the connection pool, and runs all pending migrations.
func Open(path string) (*DB, error) {
	// Ensure the parent directory exists. The default data dir (see
	// cmd.defaultDBPath) won't exist on first run; the SQLite driver creates
	// the file but not the directory tree. A new directory is owner-only.
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := secfile.MkdirAll(dir); err != nil {
			return nil, fmt.Errorf("creating data directory %s: %w", dir, err)
		}
	}
	// The database holds findings, enrollment secrets and agent state, so it
	// is created owner-only rather than with the umask default (often 0644).
	onDisk := path != ":memory:" && !strings.HasPrefix(path, "file:")
	if onDisk {
		if f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
			f.Close()
		} else if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("creating database %s: %w", path, err)
		}
	}
	// WAL mode enables concurrent readers with a single writer.
	// Foreign keys are enforced at the connection level (SQLite default is off).
	// _busy_timeout makes a writer wait up to 5s for the lock instead of returning
	// SQLITE_BUSY immediately when another connection in the pool is writing.
	// Driver is modernc.org/sqlite (pure Go, no CGO) so the binary cross-compiles
	// to a static .exe with no C toolchain. modernc takes PRAGMAs via _pragma=
	// function syntax rather than mattn's _journal_mode=… query keys.
	// synchronous(NORMAL) is crash-safe in WAL mode while cutting fsync overhead;
	// cache_size(-64000) grants a 64 MiB page cache; temp_store(MEMORY) keeps temp
	// B-trees off disk; mmap_size(268435456) accelerates read-heavy scans;
	// _txlock=immediate avoids read->write upgrade SQLITE_BUSY deadlocks.
	dsn := path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)" +
		"&_pragma=foreign_keys(on)&_pragma=busy_timeout(5000)" +
		"&_pragma=cache_size(-64000)&_pragma=temp_store(MEMORY)" +
		"&_pragma=mmap_size(268435456)&_txlock=immediate"
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if err := conn.Ping(); err != nil {
		conn.Close()
		return nil, err
	}
	if onDisk {
		restrictDBFiles(path)
		// WAL + _txlock=immediate + 5s busy_timeout allow concurrent readers and
		// safe serialized writers without deadlocking tests/callers holding a tx.
		conn.SetMaxOpenConns(5)
		conn.SetMaxIdleConns(2)
		conn.SetConnMaxLifetime(30 * time.Minute)
	} else {
		// In-memory SQLite must stay on a single connection so tables remain visible.
		conn.SetMaxOpenConns(1)
		conn.SetMaxIdleConns(1)
	}
	db := &DB{conn: conn}
	if err := db.migrate(); err != nil {
		conn.Close()
		return nil, err
	}
	return db, nil
}

// restrictDBFiles tightens the database and its WAL/SHM side files to
// owner-only access, which also hardens databases created by older versions.
// A failure (e.g. a file owned by another account) is reported, not fatal.
func restrictDBFiles(path string) {
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if err := secfile.Restrict(p); err != nil {
			fmt.Fprintf(os.Stderr, "[!] could not restrict permissions on %s: %v\n", p, err)
		}
	}
}

// Close closes the underlying database connection.
func (db *DB) Close() error {
	return db.conn.Close()
}

// migration represents a single schema version.
type migration struct {
	version int
	sql     string
}

// migrationV37 preserves the intelligence integration SQL without importing its services.
//
//go:embed migrations/037_intelligence.sql
var migrationV37 string

//go:embed migrations/039_network_assessments.sql
var migrationV39 string

//go:embed migrations/042_agent_result_integrity.sql
var migrationV42 string

//go:embed migrations/043_malcolm.sql
var migrationV43 string

//go:embed migrations/044_host_admission.sql
var migrationV44 string

//go:embed migrations/045_async_jobs.sql
var migrationV45 string

//go:embed migrations/046_sentinel_swarm.sql
var migrationV46 string

// migrations are applied in order. Each migration is idempotent
// (uses IF NOT EXISTS / ADD COLUMN checks where needed).
var migrations = []migration{
	{version: 1, sql: migrationV1},
	{version: 2, sql: migrationV2},
	{version: 3, sql: migrationV3},
	{version: 4, sql: migrationV4},
	{version: 5, sql: migrationV5},
	{version: 6, sql: migrationV6},
	{version: 7, sql: migrationV7},
	{version: 8, sql: migrationV8},
	{version: 9, sql: migrationV9},
	{version: 10, sql: migrationV10},
	{version: 11, sql: migrationV11},
	{version: 12, sql: migrationV12},
	{version: 13, sql: migrationV13},
	{version: 14, sql: migrationV14},
	{version: 15, sql: migrationV15},
	{version: 16, sql: migrationV16},
	{version: 17, sql: migrationV17},
	{version: 18, sql: migrationV18},
	{version: 19, sql: migrationV19},
	{version: 20, sql: migrationV20},
	{version: 21, sql: migrationV21},
	{version: 22, sql: migrationV22},
	{version: 23, sql: migrationV23},
	{version: 24, sql: migrationV24},
	{version: 25, sql: migrationV25},
	{version: 26, sql: migrationV26},
	{version: 27, sql: migrationV27},
	{version: 28, sql: migrationV28},
	{version: 29, sql: migrationV29},
	{version: 30, sql: migrationV30},
	{version: 31, sql: migrationV31},
	{version: 32, sql: migrationV32},
	{version: 33, sql: migrationV33},
	{version: 34, sql: migrationV34},
	{version: 35, sql: migrationV35},
	{version: 36, sql: migrationV36},
	{version: 37, sql: migrationV37},
	{version: 38, sql: migrationV38},
	{version: 39, sql: migrationV39},
	{version: 40, sql: migrationV40},
	{version: 41, sql: migrationV41},
	{version: 42, sql: migrationV42},
	{version: 43, sql: migrationV43},
	{version: 44, sql: migrationV44},
	{version: 45, sql: migrationV45},
	{version: 46, sql: migrationV46},
}

func (db *DB) migrate() error {
	// Create the migration tracking table.
	_, err := db.conn.Exec(`
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`)
	if err != nil {
		return fmt.Errorf("creating schema_migrations table: %w", err)
	}

	for _, m := range migrations {
		var exists int
		err := db.conn.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&exists)
		if err != nil {
			return fmt.Errorf("checking migration v%d: %w", m.version, err)
		}
		if exists > 0 {
			continue
		}

		// Apply the migration body and record its version atomically, so a crash
		// or failure mid-migration can't leave a half-applied schema that the
		// version row claims is done (or re-runs and fails on an already-applied
		// change). Note: SQLite DDL is transactional.
		tx, err := db.conn.Begin()
		if err != nil {
			return fmt.Errorf("begin migration v%d: %w", m.version, err)
		}
		if _, err := tx.Exec(m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("applying migration v%d: %w", m.version, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version) VALUES (?)`, m.version); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("recording migration v%d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("committing migration v%d: %w", m.version, err)
		}
	}

	return nil
}

// LatestSchemaVersion is the newest migration this binary knows about.
func LatestSchemaVersion() int {
	return migrations[len(migrations)-1].version
}

// SchemaVersion returns the highest applied migration version.
func (db *DB) SchemaVersion() (int, error) {
	var v int
	err := db.conn.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&v)
	return v, err
}

// --- Migration V1: Original schema (Phases 1-3) ---

const migrationV1 = `
CREATE TABLE IF NOT EXISTS assets (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	context     TEXT NOT NULL,
	ip_address  TEXT NOT NULL,
	hostname    TEXT NOT NULL DEFAULT '',
	fqdn        TEXT NOT NULL DEFAULT '',
	environment TEXT NOT NULL DEFAULT '',
	domain_name TEXT NOT NULL DEFAULT '',
	os_family   TEXT NOT NULL DEFAULT '',
	os_version  TEXT NOT NULL DEFAULT '',
	os_build    TEXT NOT NULL DEFAULT '',
	first_seen  DATETIME NOT NULL,
	last_seen   DATETIME NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_assets_context_ip
	ON assets(context, ip_address);

CREATE TABLE IF NOT EXISTS findings (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	asset_id      INTEGER NOT NULL REFERENCES assets(id),
	scanner       TEXT NOT NULL,
	category      TEXT NOT NULL,
	title         TEXT NOT NULL,
	severity      TEXT NOT NULL,
	evidence      TEXT NOT NULL DEFAULT '',
	discovered_at DATETIME NOT NULL,
	state         TEXT NOT NULL DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS scan_runs (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	tool           TEXT NOT NULL,
	target         TEXT NOT NULL,
	start_time     DATETIME NOT NULL,
	end_time       DATETIME,
	status         TEXT NOT NULL DEFAULT 'running',
	artifact_paths TEXT NOT NULL DEFAULT ''
);
`

// --- Migration V2: Phase 4 — Schema expansion ---

const migrationV2 = `
-- Tenants table
CREATE TABLE IF NOT EXISTS tenants (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	name             TEXT NOT NULL,
	slug             TEXT NOT NULL UNIQUE,
	frameworks       TEXT NOT NULL DEFAULT '',
	critical_sla_days INTEGER NOT NULL DEFAULT 15,
	high_sla_days    INTEGER NOT NULL DEFAULT 30,
	medium_sla_days  INTEGER NOT NULL DEFAULT 90,
	low_sla_days     INTEGER NOT NULL DEFAULT 180,
	created_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Default tenant for single-instance mode
INSERT OR IGNORE INTO tenants (id, name, slug) VALUES (1, 'Default', 'default');

-- Vulnerabilities table (global, not per-tenant)
CREATE TABLE IF NOT EXISTS vulnerabilities (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	cve_id           TEXT NOT NULL UNIQUE,
	cwe_ids          TEXT NOT NULL DEFAULT '',
	title            TEXT NOT NULL DEFAULT '',
	description      TEXT NOT NULL DEFAULT '',
	published_at     DATETIME,
	cvss_v3_score    REAL NOT NULL DEFAULT 0,
	cvss_v3_vector   TEXT NOT NULL DEFAULT '',
	cvss_v4_score    REAL NOT NULL DEFAULT 0,
	cvss_v4_vector   TEXT NOT NULL DEFAULT '',
	epss_score       REAL NOT NULL DEFAULT 0,
	epss_percentile  REAL NOT NULL DEFAULT 0,
	epss_updated_at  DATETIME,
	in_kev           INTEGER NOT NULL DEFAULT 0,
	kev_date_added   TEXT NOT NULL DEFAULT '',
	kev_due_date     TEXT NOT NULL DEFAULT '',
	exploit_available INTEGER NOT NULL DEFAULT 0,
	exploit_maturity TEXT NOT NULL DEFAULT 'none',
	references_json  TEXT NOT NULL DEFAULT '[]',
	affected_packages TEXT NOT NULL DEFAULT '[]',
	source           TEXT NOT NULL DEFAULT '',
	source_url       TEXT NOT NULL DEFAULT '',
	created_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cve ON vulnerabilities(cve_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_epss ON vulnerabilities(epss_score);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_kev ON vulnerabilities(in_kev);

-- Software table (per-asset inventory)
CREATE TABLE IF NOT EXISTS software (
	id                  INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id           INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	asset_id            INTEGER NOT NULL REFERENCES assets(id),
	name                TEXT NOT NULL,
	vendor              TEXT NOT NULL DEFAULT '',
	version             TEXT NOT NULL DEFAULT '',
	version_normalized  TEXT NOT NULL DEFAULT '',
	cpe23               TEXT NOT NULL DEFAULT '',
	purl                TEXT NOT NULL DEFAULT '',
	software_type       TEXT NOT NULL DEFAULT 'application',
	eol_date            TEXT NOT NULL DEFAULT '',
	eol_extended_date   TEXT NOT NULL DEFAULT '',
	first_seen_at       DATETIME NOT NULL,
	last_seen_at        DATETIME NOT NULL,
	source              TEXT NOT NULL DEFAULT '',
	created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_software_asset ON software(asset_id);
CREATE INDEX IF NOT EXISTS idx_software_tenant ON software(tenant_id);
CREATE INDEX IF NOT EXISTS idx_software_cpe ON software(cpe23);
CREATE INDEX IF NOT EXISTS idx_software_purl ON software(purl);
CREATE UNIQUE INDEX IF NOT EXISTS idx_software_dedup ON software(asset_id, name, version);

-- Expand assets table
ALTER TABLE assets ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id);
ALTER TABLE assets ADD COLUMN mac_address TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN asset_type TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE assets ADD COLUMN criticality TEXT NOT NULL DEFAULT 'medium';
ALTER TABLE assets ADD COLUMN is_internet_facing INTEGER NOT NULL DEFAULT 0;
ALTER TABLE assets ADD COLUMN network_zone TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN eol_date TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN lifecycle_status TEXT NOT NULL DEFAULT 'active';
ALTER TABLE assets ADD COLUMN warranty_expiry TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN in_scope_cmmc INTEGER NOT NULL DEFAULT 0;
ALTER TABLE assets ADD COLUMN asset_category TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN agent_installed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE assets ADD COLUMN agent_version TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN agent_last_heartbeat DATETIME;
ALTER TABLE assets ADD COLUMN last_authenticated_scan DATETIME;
ALTER TABLE assets ADD COLUMN credentialed_scan INTEGER NOT NULL DEFAULT 0;
ALTER TABLE assets ADD COLUMN tags TEXT NOT NULL DEFAULT '';

-- Expand findings table
ALTER TABLE findings ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id);
ALTER TABLE findings ADD COLUMN vulnerability_id INTEGER DEFAULT 0;
ALTER TABLE findings ADD COLUMN cve_id TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN cwe_id TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN cvss_base_score REAL NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN cvss_base_vector TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN cvss_v4_score REAL NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN cvss_v4_vector TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN epss_score REAL NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN epss_percentile REAL NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN in_kev INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN kev_due_date TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN exploit_available INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN exploit_maturity TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN port INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN protocol TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN service TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN fingerprint_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN is_duplicate INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN duplicate_of_id INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN scanner_finding_id TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN raw_output TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN remediation_due_date TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN remediated_at DATETIME;
ALTER TABLE findings ADD COLUMN assigned_to TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN risk_accepted_by TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN risk_accepted_at DATETIME;
ALTER TABLE findings ADD COLUMN risk_accepted_expiry TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN updated_at DATETIME;

CREATE INDEX IF NOT EXISTS idx_findings_tenant ON findings(tenant_id);
CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings(cve_id);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint_hash);
CREATE INDEX IF NOT EXISTS idx_findings_state ON findings(state);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);

-- Expand scan_runs table
ALTER TABLE scan_runs ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id);
`

// --- Migration V3: Threat intel sources on vulnerabilities ---

const migrationV3 = `
ALTER TABLE vulnerabilities ADD COLUMN threat_intel_sources TEXT NOT NULL DEFAULT '';
`

// --- Migration V4: IOC storage ---

const migrationV4 = `
CREATE TABLE IF NOT EXISTS iocs (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	type       TEXT NOT NULL,
	value      TEXT NOT NULL,
	source     TEXT NOT NULL,
	severity   TEXT NOT NULL DEFAULT 'medium',
	first_seen DATETIME NOT NULL,
	last_seen  DATETIME NOT NULL,
	tags       TEXT NOT NULL DEFAULT '',
	active     INTEGER NOT NULL DEFAULT 1
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_iocs_type_value ON iocs(type, value);
CREATE INDEX IF NOT EXISTS idx_iocs_source ON iocs(source);
CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type);
`

// --- Migration V5: Scheduling & automation ---

const migrationV5 = `
CREATE TABLE IF NOT EXISTS schedules (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id   INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	name        TEXT NOT NULL UNIQUE,
	command     TEXT NOT NULL,
	cron_expr   TEXT NOT NULL,
	enabled     INTEGER NOT NULL DEFAULT 1,
	last_run_at DATETIME,
	last_status TEXT NOT NULL DEFAULT '',
	created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_schedules_tenant ON schedules(tenant_id);
CREATE INDEX IF NOT EXISTS idx_schedules_enabled ON schedules(enabled);

CREATE TABLE IF NOT EXISTS schedule_runs (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	schedule_id INTEGER NOT NULL REFERENCES schedules(id),
	started_at  DATETIME NOT NULL,
	finished_at DATETIME,
	status      TEXT NOT NULL DEFAULT 'running',
	output      TEXT NOT NULL DEFAULT '',
	error_msg   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_schedule_runs_schedule ON schedule_runs(schedule_id);
CREATE INDEX IF NOT EXISTS idx_schedule_runs_status ON schedule_runs(status);
`

// --- Migration V6: Integrity verification, AD scan results, immutable backups ---

const migrationV6 = `
ALTER TABLE scan_runs ADD COLUMN merkle_root TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS ad_scan_results (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id       INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	server          TEXT NOT NULL,
	base_dn         TEXT NOT NULL,
	overall_score   INTEGER NOT NULL DEFAULT 0,
	category_scores TEXT NOT NULL DEFAULT '{}',
	total_checks    INTEGER NOT NULL DEFAULT 0,
	passed_checks   INTEGER NOT NULL DEFAULT 0,
	failed_checks   INTEGER NOT NULL DEFAULT 0,
	results_json    TEXT NOT NULL DEFAULT '[]',
	scanned_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ad_scan_results_tenant ON ad_scan_results(tenant_id);

CREATE TABLE IF NOT EXISTS backup_entries (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id       INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	scan_run_id     INTEGER NOT NULL DEFAULT 0,
	backup_type     TEXT NOT NULL DEFAULT 'scan_result',
	status          TEXT NOT NULL DEFAULT 'pending',
	finding_count   INTEGER NOT NULL DEFAULT 0,
	data_json       TEXT NOT NULL DEFAULT '',
	content_hash    TEXT NOT NULL DEFAULT '',
	previous_hash   TEXT NOT NULL DEFAULT '',
	hmac_signature  TEXT NOT NULL DEFAULT '',
	merkle_root     TEXT NOT NULL DEFAULT '',
	immutable       INTEGER NOT NULL DEFAULT 0,
	created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	verified_at     DATETIME
);

CREATE INDEX IF NOT EXISTS idx_backup_entries_tenant ON backup_entries(tenant_id);
CREATE INDEX IF NOT EXISTS idx_backup_entries_scan ON backup_entries(scan_run_id);
`

// --- Migration V7: M365 cloud scan results ---

const migrationV7 = `
CREATE TABLE IF NOT EXISTS m365_scan_results (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id       INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	azure_tenant_id TEXT NOT NULL,
	overall_score   INTEGER NOT NULL DEFAULT 0,
	category_scores TEXT NOT NULL DEFAULT '{}',
	total_checks    INTEGER NOT NULL DEFAULT 0,
	passed_checks   INTEGER NOT NULL DEFAULT 0,
	failed_checks   INTEGER NOT NULL DEFAULT 0,
	results_json    TEXT NOT NULL DEFAULT '[]',
	scanned_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_m365_scan_results_tenant ON m365_scan_results(tenant_id);
`

// --- Migration V8: Agent registration ---

const migrationV8 = `
CREATE TABLE IF NOT EXISTS agents (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	agent_id        TEXT NOT NULL UNIQUE,
	tenant_id       INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	hostname        TEXT NOT NULL,
	ip_address      TEXT NOT NULL,
	os_family       TEXT NOT NULL DEFAULT '',
	os_version      TEXT NOT NULL DEFAULT '',
	agent_version   TEXT NOT NULL DEFAULT '',
	status          TEXT NOT NULL DEFAULT 'active',
	last_heartbeat  DATETIME,
	created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_agents_tenant ON agents(tenant_id);
CREATE INDEX IF NOT EXISTS idx_agents_status ON agents(status);
`

// --- Migration V9: EDR integration (Wazuh) ---

const migrationV9 = `
CREATE TABLE IF NOT EXISTS edr_syncs (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id    INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	sync_type    TEXT NOT NULL,
	status       TEXT NOT NULL DEFAULT 'running',
	items_synced INTEGER NOT NULL DEFAULT 0,
	error_msg    TEXT NOT NULL DEFAULT '',
	started_at   DATETIME NOT NULL,
	completed_at DATETIME
);

CREATE INDEX IF NOT EXISTS idx_edr_syncs_tenant ON edr_syncs(tenant_id);
CREATE INDEX IF NOT EXISTS idx_edr_syncs_type ON edr_syncs(sync_type);

CREATE TABLE IF NOT EXISTS edr_agent_mappings (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id       INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	wazuh_agent_id  TEXT NOT NULL,
	asset_id        INTEGER NOT NULL REFERENCES assets(id),
	last_synced_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(tenant_id, wazuh_agent_id)
);

CREATE INDEX IF NOT EXISTS idx_edr_agent_mappings_tenant ON edr_agent_mappings(tenant_id);
`

// --- Migration V10: Patch management ---

const migrationV10 = `
CREATE TABLE IF NOT EXISTS patch_policies (
	id                  INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id           INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	name                TEXT NOT NULL,
	description         TEXT NOT NULL DEFAULT '',
	os_filter           TEXT NOT NULL DEFAULT 'all',
	category_filter     TEXT NOT NULL DEFAULT 'all',
	severity_filter     TEXT NOT NULL DEFAULT 'all',
	auto_approve        INTEGER NOT NULL DEFAULT 0,
	approval_delay_days INTEGER NOT NULL DEFAULT 0,
	maintenance_window  TEXT NOT NULL DEFAULT '',
	reboot_policy       TEXT NOT NULL DEFAULT 'if_required',
	enabled             INTEGER NOT NULL DEFAULT 1,
	created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_patch_policies_tenant ON patch_policies(tenant_id);

CREATE TABLE IF NOT EXISTS patch_entries (
	id                INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id         INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	package_name      TEXT NOT NULL,
	vendor            TEXT NOT NULL DEFAULT '',
	current_version   TEXT NOT NULL DEFAULT '',
	available_version TEXT NOT NULL DEFAULT '',
	os                TEXT NOT NULL DEFAULT '',
	category          TEXT NOT NULL DEFAULT 'third_party',
	severity          TEXT NOT NULL DEFAULT 'medium',
	cves              TEXT NOT NULL DEFAULT '',
	kb_article        TEXT NOT NULL DEFAULT '',
	release_date      TEXT NOT NULL DEFAULT '',
	reboot_required   INTEGER NOT NULL DEFAULT 0,
	status            TEXT NOT NULL DEFAULT 'available',
	approved_at       DATETIME,
	approved_by       TEXT NOT NULL DEFAULT '',
	created_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_patch_entries_tenant ON patch_entries(tenant_id);
CREATE INDEX IF NOT EXISTS idx_patch_entries_status ON patch_entries(status);
CREATE INDEX IF NOT EXISTS idx_patch_entries_os ON patch_entries(os);
CREATE INDEX IF NOT EXISTS idx_patch_entries_severity ON patch_entries(severity);

CREATE TABLE IF NOT EXISTS patch_deployments (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id     INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	patch_id      INTEGER NOT NULL REFERENCES patch_entries(id),
	asset_id      INTEGER NOT NULL REFERENCES assets(id),
	agent_id      TEXT NOT NULL DEFAULT '',
	status        TEXT NOT NULL DEFAULT 'pending',
	error_msg     TEXT NOT NULL DEFAULT '',
	started_at    DATETIME,
	completed_at  DATETIME,
	reboot_needed INTEGER NOT NULL DEFAULT 0,
	pre_snapshot  TEXT NOT NULL DEFAULT '',
	post_snapshot TEXT NOT NULL DEFAULT '',
	created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_patch_deployments_tenant ON patch_deployments(tenant_id);
CREATE INDEX IF NOT EXISTS idx_patch_deployments_patch ON patch_deployments(patch_id);
CREATE INDEX IF NOT EXISTS idx_patch_deployments_asset ON patch_deployments(asset_id);
CREATE INDEX IF NOT EXISTS idx_patch_deployments_status ON patch_deployments(status);
`

// --- Migration V11: Remote sessions ---

const migrationV11 = `
CREATE TABLE IF NOT EXISTS remote_sessions (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	session_id      TEXT NOT NULL UNIQUE,
	agent_id        TEXT NOT NULL,
	tenant_id       INTEGER NOT NULL DEFAULT 1,
	session_type    TEXT NOT NULL DEFAULT 'terminal',
	status          TEXT NOT NULL DEFAULT 'pending',
	initiated_by    TEXT NOT NULL DEFAULT '',
	width           INTEGER NOT NULL DEFAULT 80,
	height          INTEGER NOT NULL DEFAULT 24,
	bytes_sent      INTEGER NOT NULL DEFAULT 0,
	bytes_recv      INTEGER NOT NULL DEFAULT 0,
	started_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	ended_at        DATETIME,
	created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_remote_sessions_agent ON remote_sessions(agent_id);
CREATE INDEX IF NOT EXISTS idx_remote_sessions_tenant ON remote_sessions(tenant_id);
CREATE INDEX IF NOT EXISTS idx_remote_sessions_status ON remote_sessions(status);
`

// --- Migration V12: Performance indexes ---

const migrationV12 = `
CREATE INDEX IF NOT EXISTS idx_findings_asset_id ON findings(asset_id);
CREATE INDEX IF NOT EXISTS idx_software_asset_id ON software(asset_id);
CREATE INDEX IF NOT EXISTS idx_agents_agent_id ON agents(agent_id);
`

// --- Migration V13: Agent tasks + result storage ---

const migrationV13 = `
CREATE TABLE IF NOT EXISTS agent_tasks (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	task_id    TEXT NOT NULL UNIQUE,
	agent_id   TEXT NOT NULL,
	command    TEXT NOT NULL,
	params     TEXT NOT NULL DEFAULT '',
	status     TEXT NOT NULL DEFAULT 'pending',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	claimed_at DATETIME,
	completed_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_agent_tasks_agent ON agent_tasks(agent_id, status);

CREATE TABLE IF NOT EXISTS agent_results (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	agent_id   TEXT NOT NULL,
	scan_type  TEXT NOT NULL,
	result_json TEXT NOT NULL DEFAULT '{}',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_agent_results_agent ON agent_results(agent_id);
`

// --- Migration V14: Audit logging ---

const migrationV14 = `
CREATE TABLE IF NOT EXISTS audit_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	action TEXT NOT NULL,
	user_id TEXT NOT NULL DEFAULT '',
	username TEXT NOT NULL DEFAULT '',
	ip_address TEXT NOT NULL DEFAULT '',
	resource TEXT NOT NULL DEFAULT '',
	resource_id TEXT NOT NULL DEFAULT '',
	detail TEXT NOT NULL DEFAULT '',
	success INTEGER NOT NULL DEFAULT 1,
	metadata TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_events_tenant ON audit_events(tenant_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_user ON audit_events(user_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_action ON audit_events(action);
CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp ON audit_events(timestamp DESC);
`

// --- Migration V15: Attack path analysis ---

const migrationV15 = `
CREATE TABLE IF NOT EXISTS attack_path_results (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	paths_json TEXT NOT NULL DEFAULT '[]',
	total_paths INTEGER NOT NULL DEFAULT 0,
	critical_paths INTEGER NOT NULL DEFAULT 0,
	assets_at_risk INTEGER NOT NULL DEFAULT 0,
	top_entry_points TEXT NOT NULL DEFAULT '[]',
	duration_ms INTEGER NOT NULL DEFAULT 0,
	analyzed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_attack_path_tenant ON attack_path_results(tenant_id);
`

// --- Migration V16: Incident response ---

const migrationV16 = `
CREATE TABLE IF NOT EXISTS incidents (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	title TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT 'medium',
	status TEXT NOT NULL DEFAULT 'open',
	category TEXT NOT NULL DEFAULT 'other',
	assigned_to TEXT NOT NULL DEFAULT '',
	lead_analyst TEXT NOT NULL DEFAULT '',
	finding_ids TEXT NOT NULL DEFAULT '[]',
	tags TEXT NOT NULL DEFAULT '',
	detected_at DATETIME,
	acknowledged_at DATETIME,
	contained_at DATETIME,
	resolved_at DATETIME,
	closed_at DATETIME,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_incidents_tenant ON incidents(tenant_id);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);

CREATE TABLE IF NOT EXISTS incident_timeline (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	incident_id INTEGER NOT NULL REFERENCES incidents(id),
	timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	actor TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_timeline_incident ON incident_timeline(incident_id);
`

// --- Migration V17: Workflow automation ---

const migrationV17 = `
CREATE TABLE IF NOT EXISTS workflows (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	name TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	trigger_type TEXT NOT NULL,
	conditions TEXT NOT NULL DEFAULT '{}',
	steps_json TEXT NOT NULL DEFAULT '[]',
	run_count INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_workflows_tenant ON workflows(tenant_id);

CREATE TABLE IF NOT EXISTS workflow_executions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	workflow_id INTEGER NOT NULL REFERENCES workflows(id),
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	status TEXT NOT NULL DEFAULT 'running',
	trigger_event TEXT NOT NULL DEFAULT '',
	steps_json TEXT NOT NULL DEFAULT '[]',
	error TEXT NOT NULL DEFAULT '',
	started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	completed_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_executions_workflow ON workflow_executions(workflow_id);
CREATE INDEX IF NOT EXISTS idx_executions_tenant ON workflow_executions(tenant_id);
`

// --- Migration V18: Threat intelligence feeds and IOCs ---

const migrationV18 = `
CREATE TABLE IF NOT EXISTS threat_feeds (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	name TEXT NOT NULL,
	feed_type TEXT NOT NULL,
	url TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	poll_interval_minutes INTEGER NOT NULL DEFAULT 60,
	last_poll_at DATETIME,
	ioc_count INTEGER NOT NULL DEFAULT 0,
	description TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_threat_feeds_tenant ON threat_feeds(tenant_id);

CREATE TABLE IF NOT EXISTS threat_iocs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	ioc_type TEXT NOT NULL,
	value TEXT NOT NULL,
	source TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT 'medium',
	first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	tags TEXT NOT NULL DEFAULT '[]',
	threat_actors TEXT NOT NULL DEFAULT '[]',
	campaigns TEXT NOT NULL DEFAULT '[]',
	confidence REAL NOT NULL DEFAULT 0.5,
	active INTEGER NOT NULL DEFAULT 1,
	description TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_threat_iocs_tenant ON threat_iocs(tenant_id);
CREATE INDEX IF NOT EXISTS idx_threat_iocs_type_value ON threat_iocs(ioc_type, value);
CREATE INDEX IF NOT EXISTS idx_threat_iocs_source ON threat_iocs(source);
`

// --- Migration V19: Jira/Slack integrations ---

const migrationV19 = `
CREATE TABLE IF NOT EXISTS integrations (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	name TEXT NOT NULL,
	provider TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	config TEXT NOT NULL DEFAULT '{}',
	last_sync_at DATETIME,
	last_error TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_integrations_tenant ON integrations(tenant_id);

CREATE TABLE IF NOT EXISTS integration_sync_results (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	integration_id INTEGER NOT NULL REFERENCES integrations(id),
	action TEXT NOT NULL,
	external_id TEXT NOT NULL DEFAULT '',
	success INTEGER NOT NULL DEFAULT 1,
	error TEXT NOT NULL DEFAULT '',
	timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sync_results_integration ON integration_sync_results(integration_id);
`

// --- Migration V20: EASM (External Attack Surface Management) ---

const migrationV20 = `
CREATE TABLE IF NOT EXISTS external_assets (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	asset_type TEXT NOT NULL,
	value TEXT NOT NULL,
	hostname TEXT NOT NULL DEFAULT '',
	ip_address TEXT NOT NULL DEFAULT '',
	port INTEGER NOT NULL DEFAULT 0,
	protocol TEXT NOT NULL DEFAULT '',
	service TEXT NOT NULL DEFAULT '',
	version TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT '',
	risk_level TEXT NOT NULL DEFAULT 'info',
	risk_score INTEGER NOT NULL DEFAULT 0,
	risk_factors TEXT NOT NULL DEFAULT '[]',
	first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	is_new INTEGER NOT NULL DEFAULT 1,
	linked_internal_asset_id INTEGER NOT NULL DEFAULT 0,
	tls_version TEXT NOT NULL DEFAULT '',
	cert_expiry DATETIME,
	tags TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_external_assets_tenant ON external_assets(tenant_id);
CREATE INDEX IF NOT EXISTS idx_external_assets_type ON external_assets(asset_type);
CREATE INDEX IF NOT EXISTS idx_external_assets_risk ON external_assets(risk_level);

CREATE TABLE IF NOT EXISTS easm_certificates (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	subject TEXT NOT NULL,
	issuer TEXT NOT NULL DEFAULT '',
	sans TEXT NOT NULL DEFAULT '[]',
	not_before DATETIME NOT NULL,
	not_after DATETIME NOT NULL,
	serial_number TEXT NOT NULL DEFAULT '',
	is_expired INTEGER NOT NULL DEFAULT 0,
	is_expiring_soon INTEGER NOT NULL DEFAULT 0,
	is_weak_algorithm INTEGER NOT NULL DEFAULT 0,
	source TEXT NOT NULL DEFAULT '',
	discovered_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_easm_certs_tenant ON easm_certificates(tenant_id);

CREATE TABLE IF NOT EXISTS easm_subdomains (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	domain TEXT NOT NULL,
	subdomain TEXT NOT NULL,
	record_type TEXT NOT NULL DEFAULT 'A',
	value TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT '',
	is_active INTEGER NOT NULL DEFAULT 1,
	first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_easm_subdomains_tenant ON easm_subdomains(tenant_id);
CREATE INDEX IF NOT EXISTS idx_easm_subdomains_domain ON easm_subdomains(domain);

CREATE TABLE IF NOT EXISTS easm_scans (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	scan_type TEXT NOT NULL DEFAULT '',
	target TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'running',
	assets_found INTEGER NOT NULL DEFAULT 0,
	certs_found INTEGER NOT NULL DEFAULT 0,
	subdomains_found INTEGER NOT NULL DEFAULT 0,
	started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	ended_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_easm_scans_tenant ON easm_scans(tenant_id);
`

// --- Migration V21: ITDR (Identity Threat Detection & Response) ---

const migrationV21 = `
CREATE TABLE IF NOT EXISTS itdr_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	user_id TEXT NOT NULL,
	username TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL,
	action TEXT NOT NULL,
	source_ip TEXT NOT NULL DEFAULT '',
	source_geo TEXT NOT NULL DEFAULT '',
	destination_host TEXT NOT NULL DEFAULT '',
	success INTEGER NOT NULL DEFAULT 1,
	risk_score REAL NOT NULL DEFAULT 0,
	metadata TEXT NOT NULL DEFAULT '{}',
	timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_itdr_events_tenant ON itdr_events(tenant_id);
CREATE INDEX IF NOT EXISTS idx_itdr_events_user ON itdr_events(user_id);

CREATE TABLE IF NOT EXISTS itdr_alerts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	user_id TEXT NOT NULL,
	threat_type TEXT NOT NULL,
	severity TEXT NOT NULL DEFAULT 'medium',
	description TEXT NOT NULL DEFAULT '',
	evidence TEXT NOT NULL DEFAULT '[]',
	risk_score REAL NOT NULL DEFAULT 0,
	acknowledged INTEGER NOT NULL DEFAULT 0,
	acknowledged_by TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_itdr_alerts_tenant ON itdr_alerts(tenant_id);
CREATE INDEX IF NOT EXISTS idx_itdr_alerts_user ON itdr_alerts(user_id);
CREATE INDEX IF NOT EXISTS idx_itdr_alerts_threat ON itdr_alerts(threat_type);

CREATE TABLE IF NOT EXISTS itdr_baselines (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	user_id TEXT NOT NULL,
	typical_ips TEXT NOT NULL DEFAULT '[]',
	typical_geos TEXT NOT NULL DEFAULT '[]',
	typical_hours TEXT NOT NULL DEFAULT '[]',
	auth_methods TEXT NOT NULL DEFAULT '[]',
	device_fingerprints TEXT NOT NULL DEFAULT '[]',
	last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(tenant_id, user_id)
);
`

// --- Migration V22: CIRP (Cyber Incident Response Plan) + Tabletop Exercises ---

const migrationV22 = `
CREATE TABLE IF NOT EXISTS cirp_plans (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	version INTEGER NOT NULL DEFAULT 1,
	status TEXT NOT NULL DEFAULT 'draft',
	org_name TEXT NOT NULL DEFAULT '',
	industry TEXT NOT NULL DEFAULT '',
	scope TEXT NOT NULL DEFAULT '{}',
	objectives TEXT NOT NULL DEFAULT '[]',
	classification_json TEXT NOT NULL DEFAULT '[]',
	escalation_json TEXT NOT NULL DEFAULT '[]',
	communication_json TEXT NOT NULL DEFAULT '[]',
	detection_json TEXT NOT NULL DEFAULT '[]',
	containment_json TEXT NOT NULL DEFAULT '[]',
	tools_json TEXT NOT NULL DEFAULT '[]',
	training_json TEXT NOT NULL DEFAULT '[]',
	regulatory_json TEXT NOT NULL DEFAULT '[]',
	approved_by TEXT NOT NULL DEFAULT '',
	approved_at DATETIME,
	review_date TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_cirp_plans_tenant ON cirp_plans(tenant_id);

CREATE TABLE IF NOT EXISTS cirp_contacts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	plan_id INTEGER NOT NULL REFERENCES cirp_plans(id),
	name TEXT NOT NULL,
	title TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL,
	email TEXT NOT NULL DEFAULT '',
	phone TEXT NOT NULL DEFAULT '',
	escalation_order INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_cirp_contacts_plan ON cirp_contacts(plan_id);

CREATE TABLE IF NOT EXISTS tabletop_scenarios (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	title TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL DEFAULT 'other',
	difficulty TEXT NOT NULL DEFAULT 'intermediate',
	duration_minutes INTEGER NOT NULL DEFAULT 60,
	industry TEXT NOT NULL DEFAULT '',
	objectives_json TEXT NOT NULL DEFAULT '[]',
	is_template INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_tabletop_scenarios_tenant ON tabletop_scenarios(tenant_id);

CREATE TABLE IF NOT EXISTS tabletop_injects (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	scenario_id INTEGER NOT NULL REFERENCES tabletop_scenarios(id),
	inject_number INTEGER NOT NULL,
	title TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	delay_minutes INTEGER NOT NULL DEFAULT 0,
	phase TEXT NOT NULL DEFAULT 'detection',
	questions_json TEXT NOT NULL DEFAULT '[]',
	expected_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_tabletop_injects_scenario ON tabletop_injects(scenario_id);

CREATE TABLE IF NOT EXISTS tabletop_exercises (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	scenario_id INTEGER NOT NULL REFERENCES tabletop_scenarios(id),
	plan_id INTEGER NOT NULL DEFAULT 0,
	title TEXT NOT NULL,
	facilitator TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'scheduled',
	participants_json TEXT NOT NULL DEFAULT '[]',
	current_inject INTEGER NOT NULL DEFAULT 0,
	overall_score INTEGER NOT NULL DEFAULT 0,
	scheduled_at DATETIME,
	started_at DATETIME,
	completed_at DATETIME,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_tabletop_exercises_tenant ON tabletop_exercises(tenant_id);
CREATE INDEX IF NOT EXISTS idx_tabletop_exercises_status ON tabletop_exercises(status);

CREATE TABLE IF NOT EXISTS tabletop_responses (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	exercise_id INTEGER NOT NULL REFERENCES tabletop_exercises(id),
	inject_id INTEGER NOT NULL REFERENCES tabletop_injects(id),
	response_text TEXT NOT NULL DEFAULT '',
	actions_json TEXT NOT NULL DEFAULT '[]',
	score INTEGER NOT NULL DEFAULT 0,
	strengths TEXT NOT NULL DEFAULT '',
	gaps TEXT NOT NULL DEFAULT '',
	timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_tabletop_responses_exercise ON tabletop_responses(exercise_id);

CREATE TABLE IF NOT EXISTS tabletop_findings (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	exercise_id INTEGER NOT NULL REFERENCES tabletop_exercises(id),
	category TEXT NOT NULL DEFAULT 'gap',
	description TEXT NOT NULL DEFAULT '',
	priority TEXT NOT NULL DEFAULT 'medium',
	assigned_to TEXT NOT NULL DEFAULT '',
	due_date TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'open',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	resolved_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_tabletop_findings_exercise ON tabletop_findings(exercise_id);
`

/// --- Migration V23: Diamond Model Events + Activity Threads ---

const migrationV23 = `
CREATE TABLE IF NOT EXISTS activity_threads (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	name TEXT NOT NULL,
	adversary TEXT NOT NULL DEFAULT 'unknown',
	campaign TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'active',
	confidence REAL NOT NULL DEFAULT 0.0,
	first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	incident_ids TEXT NOT NULL DEFAULT '[]',
	event_count INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_activity_threads_tenant ON activity_threads(tenant_id);
CREATE INDEX IF NOT EXISTS idx_activity_threads_status ON activity_threads(tenant_id, status);

CREATE TABLE IF NOT EXISTS diamond_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	thread_id INTEGER NOT NULL DEFAULT 0,
	timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	phase TEXT NOT NULL DEFAULT '',
	adversary TEXT NOT NULL DEFAULT 'unknown',
	infrastructure TEXT NOT NULL DEFAULT '',
	capability TEXT NOT NULL DEFAULT '',
	victim TEXT NOT NULL DEFAULT '',
	technique_ids TEXT NOT NULL DEFAULT '[]',
	source_type TEXT NOT NULL DEFAULT '',
	source_id INTEGER NOT NULL DEFAULT 0,
	confidence REAL NOT NULL DEFAULT 0.5,
	notes TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT 'auto',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_diamond_events_tenant ON diamond_events(tenant_id);
CREATE INDEX IF NOT EXISTS idx_diamond_events_thread ON diamond_events(thread_id);
CREATE INDEX IF NOT EXISTS idx_diamond_events_phase ON diamond_events(tenant_id, phase);
CREATE INDEX IF NOT EXISTS idx_diamond_events_adversary ON diamond_events(tenant_id, adversary);
CREATE INDEX IF NOT EXISTS idx_diamond_events_source ON diamond_events(source_type, source_id);
CREATE INDEX IF NOT EXISTS idx_diamond_events_timestamp ON diamond_events(timestamp);
`

// --- Migration V24: EDR Shield ---

const migrationV24 = `
CREATE TABLE IF NOT EXISTS edrshield_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	asset_id TEXT NOT NULL,
	hostname TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL,
	provider TEXT NOT NULL DEFAULT '',
	driver_hash TEXT NOT NULL DEFAULT '',
	driver_name TEXT NOT NULL DEFAULT '',
	process_name TEXT NOT NULL DEFAULT '',
	event_rate REAL NOT NULL DEFAULT 0,
	metadata TEXT NOT NULL DEFAULT '{}',
	timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_edrshield_events_tenant ON edrshield_events(tenant_id);
CREATE INDEX IF NOT EXISTS idx_edrshield_events_asset ON edrshield_events(tenant_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_edrshield_events_category ON edrshield_events(tenant_id, category);
CREATE INDEX IF NOT EXISTS idx_edrshield_events_driver ON edrshield_events(driver_hash);
CREATE INDEX IF NOT EXISTS idx_edrshield_events_ts ON edrshield_events(timestamp);

CREATE TABLE IF NOT EXISTS edrshield_alerts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	asset_id TEXT NOT NULL,
	hostname TEXT NOT NULL DEFAULT '',
	threat_type TEXT NOT NULL,
	severity TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	evidence TEXT NOT NULL DEFAULT '[]',
	mitre_ids TEXT NOT NULL DEFAULT '[]',
	risk_score REAL NOT NULL DEFAULT 0,
	acknowledged INTEGER NOT NULL DEFAULT 0,
	acknowledged_by TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_edrshield_alerts_tenant ON edrshield_alerts(tenant_id);
CREATE INDEX IF NOT EXISTS idx_edrshield_alerts_severity ON edrshield_alerts(tenant_id, severity);
CREATE INDEX IF NOT EXISTS idx_edrshield_alerts_threat ON edrshield_alerts(tenant_id, threat_type);
CREATE INDEX IF NOT EXISTS idx_edrshield_alerts_ts ON edrshield_alerts(created_at);

CREATE TABLE IF NOT EXISTS edrshield_baselines (
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	asset_id TEXT NOT NULL,
	provider TEXT NOT NULL DEFAULT '',
	agent_version TEXT NOT NULL DEFAULT '',
	avg_event_rate REAL NOT NULL DEFAULT 0,
	event_count INTEGER NOT NULL DEFAULT 0,
	last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	PRIMARY KEY (tenant_id, asset_id)
);

CREATE TABLE IF NOT EXISTS edrshield_loldrivers (
	sha256 TEXT PRIMARY KEY,
	md5 TEXT NOT NULL DEFAULT '',
	file_name TEXT NOT NULL DEFAULT '',
	description TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL DEFAULT 'vulnerable',
	commands TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_edrshield_loldrivers_sha ON edrshield_loldrivers(sha256);

CREATE TABLE IF NOT EXISTS edrshield_health_checks (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	asset_id TEXT NOT NULL,
	provider TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT '',
	agent_version TEXT NOT NULL DEFAULT '',
	event_rate REAL NOT NULL DEFAULT 0,
	timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_edrshield_health_tenant ON edrshield_health_checks(tenant_id);
CREATE INDEX IF NOT EXISTS idx_edrshield_health_asset ON edrshield_health_checks(tenant_id, asset_id);
`

// --- Migration V25: Shadow AI detection tables ---

const migrationV25 = `
CREATE TABLE IF NOT EXISTS shadow_ai_catalog (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	vendor TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL,
	software_patterns TEXT NOT NULL DEFAULT '[]',
	process_names TEXT NOT NULL DEFAULT '[]',
	domains TEXT NOT NULL DEFAULT '[]',
	default_ports TEXT NOT NULL DEFAULT '[]',
	data_capable INTEGER NOT NULL DEFAULT 0,
	cloud_based INTEGER NOT NULL DEFAULT 0,
	enterprise_avail INTEGER NOT NULL DEFAULT 0,
	built_in INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS shadow_ai_discoveries (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	asset_id INTEGER NOT NULL DEFAULT 0,
	catalog_id INTEGER NOT NULL DEFAULT 0,
	tool_name TEXT NOT NULL,
	category TEXT NOT NULL,
	source TEXT NOT NULL,
	evidence TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'pending_review',
	risk_score INTEGER NOT NULL DEFAULT 0,
	hostname TEXT NOT NULL DEFAULT '',
	ip_address TEXT NOT NULL DEFAULT '',
	first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	acknowledged_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_shadow_ai_disc_tenant ON shadow_ai_discoveries(tenant_id);
CREATE INDEX IF NOT EXISTS idx_shadow_ai_disc_status ON shadow_ai_discoveries(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_shadow_ai_disc_asset ON shadow_ai_discoveries(tenant_id, asset_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_shadow_ai_disc_dedup ON shadow_ai_discoveries(tenant_id, asset_id, catalog_id, source);

CREATE TABLE IF NOT EXISTS shadow_ai_policies (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	catalog_id INTEGER NOT NULL DEFAULT 0,
	category TEXT NOT NULL DEFAULT '',
	tool_name TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL DEFAULT 'block',
	risk_override INTEGER NOT NULL DEFAULT 0,
	auto_alert INTEGER NOT NULL DEFAULT 0,
	created_by TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_shadow_ai_pol_tenant ON shadow_ai_policies(tenant_id);
`

// --- Migration V26: Red team / pentest tables ---

const migrationV26 = `
CREATE TABLE IF NOT EXISTS rt_engagements (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	name TEXT NOT NULL,
	type TEXT NOT NULL DEFAULT 'pentest',
	scope TEXT NOT NULL DEFAULT '',
	rules_of_engagement TEXT NOT NULL DEFAULT '',
	start_date TEXT NOT NULL DEFAULT '',
	end_date TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'planned',
	lead_tester TEXT NOT NULL DEFAULT '',
	methodology TEXT NOT NULL DEFAULT '',
	findings_count INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_rt_eng_tenant ON rt_engagements(tenant_id);
CREATE INDEX IF NOT EXISTS idx_rt_eng_status ON rt_engagements(tenant_id, status);

CREATE TABLE IF NOT EXISTS rt_findings (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	engagement_id INTEGER NOT NULL REFERENCES rt_engagements(id),
	title TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT 'medium',
	cvss_score REAL NOT NULL DEFAULT 0,
	cvss_vector TEXT NOT NULL DEFAULT '',
	cve_id TEXT NOT NULL DEFAULT '',
	cwe_id TEXT NOT NULL DEFAULT '',
	affected_assets TEXT NOT NULL DEFAULT '[]',
	steps_to_reproduce TEXT NOT NULL DEFAULT '',
	evidence TEXT NOT NULL DEFAULT '',
	remediation TEXT NOT NULL DEFAULT '',
	mitre_ids TEXT NOT NULL DEFAULT '[]',
	status TEXT NOT NULL DEFAULT 'open',
	discovered_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_rt_find_tenant ON rt_findings(tenant_id);
CREATE INDEX IF NOT EXISTS idx_rt_find_eng ON rt_findings(engagement_id);
CREATE INDEX IF NOT EXISTS idx_rt_find_sev ON rt_findings(tenant_id, severity);

CREATE TABLE IF NOT EXISTS rt_bas_results (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	engagement_id INTEGER NOT NULL DEFAULT 0,
	tool TEXT NOT NULL DEFAULT '',
	technique_id TEXT NOT NULL,
	technique_name TEXT NOT NULL DEFAULT '',
	test_name TEXT NOT NULL DEFAULT '',
	result TEXT NOT NULL DEFAULT 'unknown',
	detection_time REAL NOT NULL DEFAULT 0,
	details TEXT NOT NULL DEFAULT '',
	executed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_rt_bas_tenant ON rt_bas_results(tenant_id);
CREATE INDEX IF NOT EXISTS idx_rt_bas_tech ON rt_bas_results(technique_id);

CREATE TABLE IF NOT EXISTS rt_attack_coverage (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1 REFERENCES tenants(id),
	technique_id TEXT NOT NULL,
	technique_name TEXT NOT NULL DEFAULT '',
	tactic TEXT NOT NULL DEFAULT '',
	tested INTEGER NOT NULL DEFAULT 0,
	detected INTEGER NOT NULL DEFAULT 0,
	blocked INTEGER NOT NULL DEFAULT 0,
	source TEXT NOT NULL DEFAULT '',
	last_tested DATETIME,
	UNIQUE(tenant_id, technique_id)
);
CREATE INDEX IF NOT EXISTS idx_rt_cov_tenant ON rt_attack_coverage(tenant_id);
`

// --- Migration V27: Shodan enrichment data on external assets ---

const migrationV27 = `
ALTER TABLE external_assets ADD COLUMN shodan_data TEXT NOT NULL DEFAULT '';
`

// migrationV28 adds the Shadow Builder Governance tables: the unified ShadowApp
// store written to by all three discovery sources, the sanctioned-path registry,
// and per-tenant config-driven risk weights.
const migrationV28 = `
CREATE TABLE IF NOT EXISTS shadow_builder_apps (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1,
	source TEXT NOT NULL,
	confidence TEXT NOT NULL DEFAULT 'unknown',
	identity_key TEXT NOT NULL,
	correlation_id TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL DEFAULT '',
	platform TEXT NOT NULL DEFAULT '',
	runtime TEXT NOT NULL DEFAULT '',
	url TEXT NOT NULL DEFAULT '',
	host TEXT NOT NULL DEFAULT '',
	path TEXT NOT NULL DEFAULT '',
	submitter TEXT NOT NULL DEFAULT '',
	reachability TEXT NOT NULL DEFAULT 'unknown',
	auth_posture TEXT NOT NULL DEFAULT 'unknown',
	sensitive_surface INTEGER NOT NULL DEFAULT 0,
	connected_systems TEXT NOT NULL DEFAULT '[]',
	embedded_credentials TEXT NOT NULL DEFAULT '[]',
	risk_score INTEGER NOT NULL DEFAULT 0,
	risk_tier TEXT NOT NULL DEFAULT 'info',
	lifecycle_state TEXT NOT NULL DEFAULT 'new',
	owner TEXT NOT NULL DEFAULT '',
	reviewer_notes TEXT NOT NULL DEFAULT '',
	first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sb_apps_identity ON shadow_builder_apps(tenant_id, identity_key);
CREATE INDEX IF NOT EXISTS idx_sb_apps_tenant ON shadow_builder_apps(tenant_id);
CREATE INDEX IF NOT EXISTS idx_sb_apps_correlation ON shadow_builder_apps(tenant_id, correlation_id);
CREATE INDEX IF NOT EXISTS idx_sb_apps_state ON shadow_builder_apps(tenant_id, lifecycle_state);
CREATE INDEX IF NOT EXISTS idx_sb_apps_owner ON shadow_builder_apps(tenant_id, owner);

CREATE TABLE IF NOT EXISTS shadow_builder_risk_weights (
	tenant_id INTEGER PRIMARY KEY,
	weights_json TEXT NOT NULL,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS shadow_builder_sanctioned (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1,
	platform TEXT NOT NULL,
	data_categories TEXT NOT NULL DEFAULT '[]',
	min_auth_standard TEXT NOT NULL DEFAULT '',
	notes TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sb_sanctioned_tenant ON shadow_builder_sanctioned(tenant_id);
`

// migrationV29 adds the case management table — investigative cases that group
// incidents, findings, and evidence under an owner and an SLA.
const migrationV29 = `
CREATE TABLE IF NOT EXISTS cases (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL DEFAULT 1,
	title TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT 'medium',
	status TEXT NOT NULL DEFAULT 'open',
	priority INTEGER NOT NULL DEFAULT 3,
	assigned_to TEXT NOT NULL DEFAULT '',
	lead_analyst TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL DEFAULT '',
	incident_ids TEXT NOT NULL DEFAULT '[]',
	finding_ids TEXT NOT NULL DEFAULT '[]',
	evidence_ids TEXT NOT NULL DEFAULT '[]',
	tags TEXT NOT NULL DEFAULT '[]',
	sla_due_date DATETIME,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	resolved_at DATETIME,
	closed_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_cases_tenant ON cases(tenant_id);
CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(tenant_id, status);
`

// migrationV30 extends agent_tasks for command-and-control: capture task output,
// exit code, and an error column so dispatched commands/scans report back to the
// dashboard (the "run anything from one console" model).
const migrationV30 = `
ALTER TABLE agent_tasks ADD COLUMN result TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_tasks ADD COLUMN exit_code INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agent_tasks ADD COLUMN error TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_tasks ADD COLUMN created_by TEXT NOT NULL DEFAULT '';
`

// migrationV31 binds each agent to its issued mTLS client certificate by
// fingerprint (SHA-256 of the cert), set at enrollment for cert-based identity.
const migrationV31 = `
ALTER TABLE agents ADD COLUMN cert_fingerprint TEXT NOT NULL DEFAULT '';
`

// migrationV32 adds per-tenant product entitlements. A row enables an add-on
// product for a tenant; no row = disabled (opt-in). Core products are always on
// and never stored here. Tenant 1 is seeded all-on at startup (web layer) so
// existing installs are unchanged.
const migrationV32 = `
CREATE TABLE IF NOT EXISTS tenant_modules (
	tenant_id  INTEGER NOT NULL REFERENCES tenants(id),
	module_key TEXT NOT NULL,
	enabled    INTEGER NOT NULL DEFAULT 0,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	PRIMARY KEY (tenant_id, module_key)
);
`

// migrationV33 adds a per-tenant enrollment secret. An agent may only register
// into a tenant whose secret it presents (like a NinjaOne/Datto install token).
// Existing tenants (incl. the default tenant 1) keep an empty secret, which means
// "no secret required" — so single-install deployments and already-issued agents
// keep enrolling unchanged. New tenants get a random secret at creation.
const migrationV33 = `
ALTER TABLE tenants ADD COLUMN enroll_secret TEXT NOT NULL DEFAULT '';
`

// migrationV34: free self-serve external assessment (lead-gen). Stores the
// submission lifecycle, double opt-in consent trail, and hashed tokens. Not
// tenant-scoped — these are anonymous public leads, not a customer's assets.
const migrationV34 = `
CREATE TABLE IF NOT EXISTS free_assessment (
	id                 TEXT PRIMARY KEY,
	domain             TEXT NOT NULL,
	email              TEXT NOT NULL,
	email_hash         TEXT NOT NULL,
	requester_ip       TEXT NOT NULL DEFAULT '',
	user_agent         TEXT NOT NULL DEFAULT '',
	state              TEXT NOT NULL,
	consent_state      TEXT NOT NULL,
	confirm_token_hash TEXT NOT NULL DEFAULT '',
	unsub_token_hash   TEXT NOT NULL DEFAULT '',
	token_expires_at   TIMESTAMP,
	submitted_at       TIMESTAMP NOT NULL,
	confirmed_at       TIMESTAMP,
	assessed_at        TIMESTAMP,
	delivered_at       TIMESTAMP,
	attempt_count      INTEGER NOT NULL DEFAULT 0,
	last_error         TEXT NOT NULL DEFAULT '',
	result_json        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_free_assessment_email_hash ON free_assessment(email_hash, submitted_at);
CREATE INDEX IF NOT EXISTS idx_free_assessment_ip ON free_assessment(requester_ip, submitted_at);
CREATE INDEX IF NOT EXISTS idx_free_assessment_confirm ON free_assessment(confirm_token_hash);
CREATE INDEX IF NOT EXISTS idx_free_assessment_unsub ON free_assessment(unsub_token_hash);
CREATE INDEX IF NOT EXISTS idx_free_assessment_state ON free_assessment(state);

-- Suppression list: unsubscribed email hashes never get mailed again.
CREATE TABLE IF NOT EXISTS free_assessment_suppression (
	email_hash     TEXT PRIMARY KEY,
	unsubscribed_at TIMESTAMP NOT NULL
);

-- Durable Shodan host cache. Aggressive caching keyed by IP so repeat domain
-- submissions do not re-spend finite Shodan credits; survives restarts.
CREATE TABLE IF NOT EXISTS shodan_host_cache (
	ip         TEXT PRIMARY KEY,
	result_json TEXT NOT NULL,
	fetched_at TIMESTAMP NOT NULL,
	expires_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shodan_cache_expires ON shodan_host_cache(expires_at);
`

// Evidence provenance remains separate from assessment time; legacy rows are unknown.
const migrationV35 = `
ALTER TABLE m365_scan_results ADD COLUMN evidence_source TEXT NOT NULL DEFAULT '';
ALTER TABLE m365_scan_results ADD COLUMN evidence_collected_at TEXT NOT NULL DEFAULT '';
`
