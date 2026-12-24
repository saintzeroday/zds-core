package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/edrshield"
)

// --- Shield Events ---

// InsertShieldEvent inserts an EDR shield event and returns its ID.
func (db *DB) InsertShieldEvent(evt *edrshield.ShieldEvent) (int64, error) {
	if evt.Timestamp.IsZero() {
		evt.Timestamp = time.Now()
	}
	metaJSON, _ := json.Marshal(evt.Metadata)

	res, err := db.conn.Exec(`
		INSERT INTO edrshield_events (
			tenant_id, asset_id, hostname, category, provider, driver_hash,
			driver_name, process_name, event_rate, metadata, timestamp
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		evt.TenantID, evt.AssetID, evt.Hostname, evt.Category, evt.Provider,
		evt.DriverHash, evt.DriverName, evt.ProcessName, evt.EventRate,
		string(metaJSON), evt.Timestamp,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListShieldEvents returns up to limit shield events for a tenant, most recent first.
func (db *DB) ListShieldEvents(tenantID int64, limit int) ([]edrshield.ShieldEvent, error) {
	q := `
		SELECT id, tenant_id, asset_id, hostname, category, provider, driver_hash,
			driver_name, process_name, event_rate, metadata, timestamp
		FROM edrshield_events WHERE tenant_id = ? ORDER BY timestamp DESC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := db.conn.Query(q, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanShieldEventRows(rows)
}

// ListShieldEventsByAsset returns up to limit shield events for a tenant's asset, most recent first.
func (db *DB) ListShieldEventsByAsset(tenantID int64, assetID string, limit int) ([]edrshield.ShieldEvent, error) {
	q := `
		SELECT id, tenant_id, asset_id, hostname, category, provider, driver_hash,
			driver_name, process_name, event_rate, metadata, timestamp
		FROM edrshield_events WHERE tenant_id = ? AND asset_id = ? ORDER BY timestamp DESC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := db.conn.Query(q, tenantID, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanShieldEventRows(rows)
}

func scanShieldEventRows(rows *sql.Rows) ([]edrshield.ShieldEvent, error) {
	var events []edrshield.ShieldEvent
	for rows.Next() {
		var evt edrshield.ShieldEvent
		var metaJSON string

		if err := rows.Scan(
			&evt.ID, &evt.TenantID, &evt.AssetID, &evt.Hostname,
			&evt.Category, &evt.Provider, &evt.DriverHash,
			&evt.DriverName, &evt.ProcessName, &evt.EventRate,
			&metaJSON, &evt.Timestamp,
		); err != nil {
			return nil, err
		}
		if metaJSON != "" && metaJSON != "{}" {
			var meta map[string]string
			if err := json.Unmarshal([]byte(metaJSON), &meta); err == nil {
				evt.Metadata = meta
			}
		}
		events = append(events, evt)
	}
	return events, rows.Err()
}

// --- Shield Alerts ---

// InsertShieldAlert inserts an EDR shield alert and returns its ID.
func (db *DB) InsertShieldAlert(alert *edrshield.ShieldAlert) (int64, error) {
	if alert.CreatedAt.IsZero() {
		alert.CreatedAt = time.Now()
	}
	evidence, _ := json.Marshal(alert.Evidence)
	mitreIDs, _ := json.Marshal(alert.MITREIDs)

	res, err := db.conn.Exec(`
		INSERT INTO edrshield_alerts (
			tenant_id, asset_id, hostname, threat_type, severity, description,
			evidence, mitre_ids, risk_score, acknowledged, acknowledged_by, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		alert.TenantID, alert.AssetID, alert.Hostname, alert.ThreatType,
		alert.Severity, alert.Description, string(evidence), string(mitreIDs),
		alert.RiskScore, boolToInt(alert.Acknowledged), alert.AcknowledgedBy,
		alert.CreatedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetShieldAlert returns the shield alert with the given ID, scoped to tenantID;
// returns nil if not found or owned by another tenant.
func (db *DB) GetShieldAlert(id, tenantID int64) (*edrshield.ShieldAlert, error) {
	var a edrshield.ShieldAlert
	var evidence, mitreIDs string
	var acknowledged int

	err := db.conn.QueryRow(`
		SELECT id, tenant_id, asset_id, hostname, threat_type, severity, description,
			evidence, mitre_ids, risk_score, acknowledged, acknowledged_by, created_at
		FROM edrshield_alerts WHERE id = ? AND tenant_id = ?`, id, tenantID).Scan(
		&a.ID, &a.TenantID, &a.AssetID, &a.Hostname, &a.ThreatType,
		&a.Severity, &a.Description, &evidence, &mitreIDs,
		&a.RiskScore, &acknowledged, &a.AcknowledgedBy, &a.CreatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.Acknowledged = acknowledged != 0
	_ = json.Unmarshal([]byte(evidence), &a.Evidence)
	_ = json.Unmarshal([]byte(mitreIDs), &a.MITREIDs)
	return &a, nil
}

// ListShieldAlerts returns all shield alerts for a tenant, most recent first.
func (db *DB) ListShieldAlerts(tenantID int64) ([]edrshield.ShieldAlert, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_id, hostname, threat_type, severity, description,
			evidence, mitre_ids, risk_score, acknowledged, acknowledged_by, created_at
		FROM edrshield_alerts WHERE tenant_id = ? ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanShieldAlertRows(rows)
}

// ListShieldAlertsBySeverity returns a tenant's shield alerts of the given severity, most recent first.
func (db *DB) ListShieldAlertsBySeverity(tenantID int64, severity string) ([]edrshield.ShieldAlert, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_id, hostname, threat_type, severity, description,
			evidence, mitre_ids, risk_score, acknowledged, acknowledged_by, created_at
		FROM edrshield_alerts WHERE tenant_id = ? AND severity = ? ORDER BY created_at DESC`,
		tenantID, severity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanShieldAlertRows(rows)
}

// ListUnacknowledgedShieldAlerts returns a tenant's unacknowledged shield alerts, most recent first.
func (db *DB) ListUnacknowledgedShieldAlerts(tenantID int64) ([]edrshield.ShieldAlert, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_id, hostname, threat_type, severity, description,
			evidence, mitre_ids, risk_score, acknowledged, acknowledged_by, created_at
		FROM edrshield_alerts WHERE tenant_id = ? AND acknowledged = 0 ORDER BY created_at DESC`,
		tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanShieldAlertRows(rows)
}

// AcknowledgeShieldAlert marks the shield alert acknowledged by the given user,
// scoped to tenantID; no-op if not found or owned by another tenant.
func (db *DB) AcknowledgeShieldAlert(id int64, by string, tenantID int64) error {
	_, err := db.conn.Exec(`
		UPDATE edrshield_alerts SET acknowledged = 1, acknowledged_by = ? WHERE id = ? AND tenant_id = ?`,
		by, id, tenantID)
	return err
}

func scanShieldAlertRows(rows *sql.Rows) ([]edrshield.ShieldAlert, error) {
	var alerts []edrshield.ShieldAlert
	for rows.Next() {
		var a edrshield.ShieldAlert
		var evidence, mitreIDs string
		var acknowledged int

		if err := rows.Scan(
			&a.ID, &a.TenantID, &a.AssetID, &a.Hostname, &a.ThreatType,
			&a.Severity, &a.Description, &evidence, &mitreIDs,
			&a.RiskScore, &acknowledged, &a.AcknowledgedBy, &a.CreatedAt,
		); err != nil {
			return nil, err
		}
		a.Acknowledged = acknowledged != 0
		_ = json.Unmarshal([]byte(evidence), &a.Evidence)
		_ = json.Unmarshal([]byte(mitreIDs), &a.MITREIDs)
		alerts = append(alerts, a)
	}
	return alerts, rows.Err()
}

// --- Agent Baselines ---

// UpsertAgentBaseline inserts or updates the behavioral baseline for an agent.
func (db *DB) UpsertAgentBaseline(bl *edrshield.AgentBaseline) error {
	if bl.LastSeen.IsZero() {
		bl.LastSeen = time.Now()
	}

	_, err := db.conn.Exec(`
		INSERT INTO edrshield_baselines (
			tenant_id, asset_id, provider, agent_version,
			avg_event_rate, event_count, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(tenant_id, asset_id) DO UPDATE SET
			provider = excluded.provider,
			agent_version = excluded.agent_version,
			avg_event_rate = excluded.avg_event_rate,
			event_count = excluded.event_count,
			last_seen = excluded.last_seen`,
		bl.TenantID, bl.AssetID, bl.Provider, bl.AgentVersion,
		bl.AvgEventRate, bl.EventCount, bl.LastSeen,
	)
	return err
}

// GetAgentBaseline returns the behavioral baseline for a tenant's asset.
func (db *DB) GetAgentBaseline(tenantID int64, assetID string) (*edrshield.AgentBaseline, error) {
	var bl edrshield.AgentBaseline

	err := db.conn.QueryRow(`
		SELECT tenant_id, asset_id, provider, agent_version,
			avg_event_rate, event_count, last_seen
		FROM edrshield_baselines WHERE tenant_id = ? AND asset_id = ?`,
		tenantID, assetID).Scan(
		&bl.TenantID, &bl.AssetID, &bl.Provider, &bl.AgentVersion,
		&bl.AvgEventRate, &bl.EventCount, &bl.LastSeen,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &bl, nil
}

// ListAgentBaselines returns all agent behavioral baselines for a tenant.
func (db *DB) ListAgentBaselines(tenantID int64) ([]edrshield.AgentBaseline, error) {
	rows, err := db.conn.Query(`
		SELECT tenant_id, asset_id, provider, agent_version,
			avg_event_rate, event_count, last_seen
		FROM edrshield_baselines WHERE tenant_id = ? ORDER BY last_seen DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var baselines []edrshield.AgentBaseline
	for rows.Next() {
		var bl edrshield.AgentBaseline
		if err := rows.Scan(
			&bl.TenantID, &bl.AssetID, &bl.Provider, &bl.AgentVersion,
			&bl.AvgEventRate, &bl.EventCount, &bl.LastSeen,
		); err != nil {
			return nil, err
		}
		baselines = append(baselines, bl)
	}
	return baselines, rows.Err()
}

// --- LOL Drivers ---

// UpsertLOLDriver inserts or updates a known living-off-the-land (vulnerable) driver record.
func (db *DB) UpsertLOLDriver(d *edrshield.LOLDriver) error {
	commands, _ := json.Marshal(d.Commands)

	_, err := db.conn.Exec(`
		INSERT INTO edrshield_loldrivers (sha256, md5, file_name, description, category, commands)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(sha256) DO UPDATE SET
			md5 = excluded.md5,
			file_name = excluded.file_name,
			description = excluded.description,
			category = excluded.category,
			commands = excluded.commands`,
		d.SHA256, d.MD5, d.FileName, d.Description, d.Category, string(commands),
	)
	return err
}

// ListLOLDrivers returns up to limit known living-off-the-land driver records.
func (db *DB) ListLOLDrivers(limit int) ([]edrshield.LOLDriver, error) {
	q := `SELECT sha256, md5, file_name, description, category, commands FROM edrshield_loldrivers`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := db.conn.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var drivers []edrshield.LOLDriver
	for rows.Next() {
		var d edrshield.LOLDriver
		var commands string
		if err := rows.Scan(&d.SHA256, &d.MD5, &d.FileName, &d.Description, &d.Category, &commands); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(commands), &d.Commands)
		drivers = append(drivers, d)
	}
	return drivers, rows.Err()
}

// LookupLOLDriverByHash returns the known living-off-the-land driver matching the given SHA-256 hash.
func (db *DB) LookupLOLDriverByHash(sha256 string) (*edrshield.LOLDriver, error) {
	var d edrshield.LOLDriver
	var commands string

	err := db.conn.QueryRow(`
		SELECT sha256, md5, file_name, description, category, commands
		FROM edrshield_loldrivers WHERE sha256 = ?`, sha256).Scan(
		&d.SHA256, &d.MD5, &d.FileName, &d.Description, &d.Category, &commands,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(commands), &d.Commands)
	return &d, nil
}

// CountLOLDrivers returns the number of known living-off-the-land driver records.
func (db *DB) CountLOLDrivers() (int, error) {
	var count int
	err := db.conn.QueryRow(`SELECT COUNT(*) FROM edrshield_loldrivers`).Scan(&count)
	return count, err
}

// --- Health Checks ---

// InsertHealthCheck records an agent health check and returns its ID.
func (db *DB) InsertHealthCheck(hc *edrshield.HealthCheck) (int64, error) {
	if hc.Timestamp.IsZero() {
		hc.Timestamp = time.Now()
	}

	res, err := db.conn.Exec(`
		INSERT INTO edrshield_health_checks (
			tenant_id, asset_id, provider, status, agent_version, event_rate, timestamp
		) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		hc.TenantID, hc.AssetID, hc.Provider, hc.Status,
		hc.AgentVersion, hc.EventRate, hc.Timestamp,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListHealthChecks returns up to limit agent health checks for a tenant, most recent first.
func (db *DB) ListHealthChecks(tenantID int64, limit int) ([]edrshield.HealthCheck, error) {
	q := `
		SELECT id, tenant_id, asset_id, provider, status, agent_version, event_rate, timestamp
		FROM edrshield_health_checks WHERE tenant_id = ? ORDER BY timestamp DESC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := db.conn.Query(q, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var checks []edrshield.HealthCheck
	for rows.Next() {
		var hc edrshield.HealthCheck
		if err := rows.Scan(
			&hc.ID, &hc.TenantID, &hc.AssetID, &hc.Provider,
			&hc.Status, &hc.AgentVersion, &hc.EventRate, &hc.Timestamp,
		); err != nil {
			return nil, err
		}
		checks = append(checks, hc)
	}
	return checks, rows.Err()
}

// --- Alert Counts ---

// ShieldAlertCounts returns the total, critical, and unacknowledged shield alert counts for a tenant.
func (db *DB) ShieldAlertCounts(tenantID int64) (total, critical, unacked int, err error) {
	err = db.conn.QueryRow(`
		SELECT
			COUNT(*),
			SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END),
			SUM(CASE WHEN acknowledged = 0 THEN 1 ELSE 0 END)
		FROM edrshield_alerts WHERE tenant_id = ?`, tenantID).Scan(&total, &critical, &unacked)
	return
}
