package store

import (
	"database/sql"
	"time"
)

// IntegrationRow represents an integration record in the database.
type IntegrationRow struct {
	ID         int64
	TenantID   int64
	Name       string
	Provider   string
	Enabled    bool
	Config     string // JSON map
	LastSyncAt *time.Time
	LastError  string
	CreatedAt  time.Time
}

// SyncResultRow represents an integration sync result record.
type SyncResultRow struct {
	ID            int64
	IntegrationID int64
	Action        string
	ExternalID    string
	Success       bool
	Error         string
	Timestamp     time.Time
}

// InsertIntegration creates a new integration record.
func (db *DB) InsertIntegration(tenantID int64, name, provider, config string) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO integrations (tenant_id, name, provider, config)
		VALUES (?, ?, ?, ?)`,
		tenantID, name, provider, config)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetIntegration returns a single integration by ID, scoped to tenantID.
// Returns nil if not found or owned by another tenant.
func (db *DB) GetIntegration(id, tenantID int64) (*IntegrationRow, error) {
	row := db.conn.QueryRow(`
		SELECT id, tenant_id, name, provider, enabled, config,
		       last_sync_at, last_error, created_at
		FROM integrations WHERE id = ? AND tenant_id = ?`, id, tenantID)
	return scanIntegrationRow(row)
}

// ListIntegrations returns all integrations for a tenant.
func (db *DB) ListIntegrations(tenantID int64) ([]IntegrationRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, name, provider, enabled, config,
		       last_sync_at, last_error, created_at
		FROM integrations WHERE tenant_id = ? ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []IntegrationRow
	for rows.Next() {
		r, err := scanIntegrationFromRows(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, *r)
	}
	return result, rows.Err()
}

// UpdateIntegration updates an integration's name, provider, enabled state, and config.
func (db *DB) UpdateIntegration(id, tenantID int64, name, provider string, enabled bool, config string) error {
	enabledInt := 0
	if enabled {
		enabledInt = 1
	}
	_, err := db.conn.Exec(`
		UPDATE integrations SET name = ?, provider = ?, enabled = ?, config = ? WHERE id = ? AND tenant_id = ?`,
		name, provider, enabledInt, config, id, tenantID)
	return err
}

// DeleteIntegration removes an integration by ID, scoped to tenantID.
func (db *DB) DeleteIntegration(id, tenantID int64) error {
	_, err := db.conn.Exec(`DELETE FROM integrations WHERE id = ? AND tenant_id = ?`, id, tenantID)
	return err
}

// InsertSyncResult records an integration sync result.
func (db *DB) InsertSyncResult(integrationID int64, action, externalID string, success bool, errMsg string) (int64, error) {
	successInt := 0
	if success {
		successInt = 1
	}
	res, err := db.conn.Exec(`
		INSERT INTO integration_sync_results (integration_id, action, external_id, success, error)
		VALUES (?, ?, ?, ?, ?)`,
		integrationID, action, externalID, successInt, errMsg)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListSyncResults returns recent sync results for an integration.
func (db *DB) ListSyncResults(integrationID int64, limit int) ([]SyncResultRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, integration_id, action, external_id, success, error, timestamp
		FROM integration_sync_results
		WHERE integration_id = ?
		ORDER BY timestamp DESC
		LIMIT ?`, integrationID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []SyncResultRow
	for rows.Next() {
		var r SyncResultRow
		var success int
		if err := rows.Scan(&r.ID, &r.IntegrationID, &r.Action, &r.ExternalID,
			&success, &r.Error, &r.Timestamp); err != nil {
			return nil, err
		}
		r.Success = success != 0
		results = append(results, r)
	}
	return results, rows.Err()
}

// SetIntegrationLastSync updates the last sync timestamp and error for an integration.
func (db *DB) SetIntegrationLastSync(id int64, syncTime time.Time, lastError string) error {
	_, err := db.conn.Exec(`
		UPDATE integrations SET last_sync_at = ?, last_error = ? WHERE id = ?`,
		syncTime, lastError, id)
	return err
}

func scanIntegrationRow(row *sql.Row) (*IntegrationRow, error) {
	var r IntegrationRow
	var enabled int
	var lastSync sql.NullTime
	err := row.Scan(&r.ID, &r.TenantID, &r.Name, &r.Provider, &enabled,
		&r.Config, &lastSync, &r.LastError, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	r.Enabled = enabled != 0
	if lastSync.Valid {
		r.LastSyncAt = &lastSync.Time
	}
	return &r, nil
}

func scanIntegrationFromRows(rows *sql.Rows) (*IntegrationRow, error) {
	var r IntegrationRow
	var enabled int
	var lastSync sql.NullTime
	err := rows.Scan(&r.ID, &r.TenantID, &r.Name, &r.Provider, &enabled,
		&r.Config, &lastSync, &r.LastError, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	r.Enabled = enabled != 0
	if lastSync.Valid {
		r.LastSyncAt = &lastSync.Time
	}
	return &r, nil
}
