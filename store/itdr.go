package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/itdr"
)

// --- Identity Events ---

// InsertIdentityEvent inserts an identity event and returns its row ID.
func (db *DB) InsertIdentityEvent(evt *itdr.IdentityEvent) (int64, error) {
	if evt.Timestamp.IsZero() {
		evt.Timestamp = time.Now()
	}
	geoJSON, _ := json.Marshal(evt.SourceGeo)
	metaJSON, _ := json.Marshal(evt.Metadata)

	res, err := db.conn.Exec(`
		INSERT INTO itdr_events (
			tenant_id, user_id, username, category, action, source_ip,
			source_geo, destination_host, success, risk_score, metadata, timestamp
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		evt.TenantID, evt.UserID, evt.Username, evt.Category, evt.Action,
		evt.SourceIP, string(geoJSON), evt.DestinationHost,
		boolToInt(evt.Success), evt.RiskScore, string(metaJSON), evt.Timestamp,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListIdentityEvents returns all identity events for a tenant.
func (db *DB) ListIdentityEvents(tenantID int64) ([]itdr.IdentityEvent, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, user_id, username, category, action, source_ip,
			source_geo, destination_host, success, risk_score, metadata, timestamp
		FROM itdr_events WHERE tenant_id = ? ORDER BY timestamp DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIdentityEventRows(rows)
}

// ListIdentityEventsByTimeRange returns events within a time range.
func (db *DB) ListIdentityEventsByTimeRange(tenantID int64, start, end time.Time) ([]itdr.IdentityEvent, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, user_id, username, category, action, source_ip,
			source_geo, destination_host, success, risk_score, metadata, timestamp
		FROM itdr_events WHERE tenant_id = ? AND timestamp >= ? AND timestamp <= ?
		ORDER BY timestamp DESC`, tenantID, start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIdentityEventRows(rows)
}

func scanIdentityEventRows(rows *sql.Rows) ([]itdr.IdentityEvent, error) {
	var events []itdr.IdentityEvent
	for rows.Next() {
		var evt itdr.IdentityEvent
		var geoJSON, metaJSON string
		var success int

		if err := rows.Scan(
			&evt.ID, &evt.TenantID, &evt.UserID, &evt.Username,
			&evt.Category, &evt.Action, &evt.SourceIP, &geoJSON,
			&evt.DestinationHost, &success, &evt.RiskScore, &metaJSON, &evt.Timestamp,
		); err != nil {
			return nil, err
		}
		evt.Success = success != 0

		if geoJSON != "" && geoJSON != "null" {
			var geo itdr.GeoLocation
			if err := json.Unmarshal([]byte(geoJSON), &geo); err == nil {
				evt.SourceGeo = &geo
			}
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

// --- Identity Alerts ---

// InsertIdentityAlert inserts an alert and returns its row ID.
func (db *DB) InsertIdentityAlert(alert *itdr.IdentityAlert) (int64, error) {
	if alert.CreatedAt.IsZero() {
		alert.CreatedAt = time.Now()
	}
	evidence, _ := json.Marshal(alert.Evidence)

	res, err := db.conn.Exec(`
		INSERT INTO itdr_alerts (
			tenant_id, user_id, threat_type, severity, description,
			evidence, risk_score, acknowledged, acknowledged_by, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		alert.TenantID, alert.UserID, alert.ThreatType, alert.Severity,
		alert.Description, string(evidence), alert.RiskScore,
		boolToInt(alert.Acknowledged), alert.AcknowledgedBy, alert.CreatedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetIdentityAlert returns an alert by ID, scoped to tenantID;
// returns nil if not found or owned by another tenant.
func (db *DB) GetIdentityAlert(id, tenantID int64) (*itdr.IdentityAlert, error) {
	var a itdr.IdentityAlert
	var evidence string
	var acknowledged int

	err := db.conn.QueryRow(`
		SELECT id, tenant_id, user_id, threat_type, severity, description,
			evidence, risk_score, acknowledged, acknowledged_by, created_at
		FROM itdr_alerts WHERE id = ? AND tenant_id = ?`, id, tenantID).Scan(
		&a.ID, &a.TenantID, &a.UserID, &a.ThreatType, &a.Severity,
		&a.Description, &evidence, &a.RiskScore,
		&acknowledged, &a.AcknowledgedBy, &a.CreatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.Acknowledged = acknowledged != 0
	_ = json.Unmarshal([]byte(evidence), &a.Evidence)
	return &a, nil
}

// ListIdentityAlerts returns all alerts for a tenant.
func (db *DB) ListIdentityAlerts(tenantID int64) ([]itdr.IdentityAlert, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, user_id, threat_type, severity, description,
			evidence, risk_score, acknowledged, acknowledged_by, created_at
		FROM itdr_alerts WHERE tenant_id = ? ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIdentityAlertRows(rows)
}

// ListIdentityAlertsByUser returns alerts for a specific user.
func (db *DB) ListIdentityAlertsByUser(tenantID int64, userID string) ([]itdr.IdentityAlert, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, user_id, threat_type, severity, description,
			evidence, risk_score, acknowledged, acknowledged_by, created_at
		FROM itdr_alerts WHERE tenant_id = ? AND user_id = ? ORDER BY created_at DESC`,
		tenantID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIdentityAlertRows(rows)
}

// ListUnacknowledgedAlerts returns unacknowledged alerts for a tenant.
func (db *DB) ListUnacknowledgedAlerts(tenantID int64) ([]itdr.IdentityAlert, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, user_id, threat_type, severity, description,
			evidence, risk_score, acknowledged, acknowledged_by, created_at
		FROM itdr_alerts WHERE tenant_id = ? AND acknowledged = 0 ORDER BY created_at DESC`,
		tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIdentityAlertRows(rows)
}

// AcknowledgeIdentityAlert marks an alert as acknowledged, scoped to tenantID;
// no-op if not found or owned by another tenant.
func (db *DB) AcknowledgeIdentityAlert(id int64, by string, tenantID int64) error {
	_, err := db.conn.Exec(`
		UPDATE itdr_alerts SET acknowledged = 1, acknowledged_by = ? WHERE id = ? AND tenant_id = ?`,
		by, id, tenantID)
	return err
}

func scanIdentityAlertRows(rows *sql.Rows) ([]itdr.IdentityAlert, error) {
	var alerts []itdr.IdentityAlert
	for rows.Next() {
		var a itdr.IdentityAlert
		var evidence string
		var acknowledged int

		if err := rows.Scan(
			&a.ID, &a.TenantID, &a.UserID, &a.ThreatType, &a.Severity,
			&a.Description, &evidence, &a.RiskScore,
			&acknowledged, &a.AcknowledgedBy, &a.CreatedAt,
		); err != nil {
			return nil, err
		}
		a.Acknowledged = acknowledged != 0
		_ = json.Unmarshal([]byte(evidence), &a.Evidence)
		alerts = append(alerts, a)
	}
	return alerts, rows.Err()
}

// ListIdentityAlertsBySeverity returns alerts filtered by severity.
func (db *DB) ListIdentityAlertsBySeverity(tenantID int64, severity string) ([]itdr.IdentityAlert, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, user_id, threat_type, severity, description,
			evidence, risk_score, acknowledged, acknowledged_by, created_at
		FROM itdr_alerts WHERE tenant_id = ? AND severity = ? ORDER BY created_at DESC`,
		tenantID, severity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIdentityAlertRows(rows)
}

// ListIdentityEventsByUser returns events for a specific user.
func (db *DB) ListIdentityEventsByUser(tenantID int64, userID string, limit int) ([]itdr.IdentityEvent, error) {
	q := `
		SELECT id, tenant_id, user_id, username, category, action, source_ip,
			source_geo, destination_host, success, risk_score, metadata, timestamp
		FROM itdr_events WHERE tenant_id = ? AND user_id = ? ORDER BY timestamp DESC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := db.conn.Query(q, tenantID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIdentityEventRows(rows)
}

// ListIdentityEventsLimited returns events with an optional limit.
func (db *DB) ListIdentityEventsLimited(tenantID int64, limit int) ([]itdr.IdentityEvent, error) {
	q := `
		SELECT id, tenant_id, user_id, username, category, action, source_ip,
			source_geo, destination_host, success, risk_score, metadata, timestamp
		FROM itdr_events WHERE tenant_id = ? ORDER BY timestamp DESC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := db.conn.Query(q, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIdentityEventRows(rows)
}

// --- Identity Baselines ---

// UpsertIdentityBaseline creates or updates a user's behavioral baseline.
func (db *DB) UpsertIdentityBaseline(bl *itdr.IdentityBaseline) error {
	if bl.LastSeen.IsZero() {
		bl.LastSeen = time.Now()
	}
	ips, _ := json.Marshal(bl.TypicalIPs)
	geos, _ := json.Marshal(bl.TypicalGeos)
	hours, _ := json.Marshal(bl.TypicalHours)
	methods, _ := json.Marshal(bl.AuthMethods)
	fingerprints, _ := json.Marshal(bl.DeviceFingerprints)

	_, err := db.conn.Exec(`
		INSERT INTO itdr_baselines (
			tenant_id, user_id, typical_ips, typical_geos, typical_hours,
			auth_methods, device_fingerprints, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(tenant_id, user_id) DO UPDATE SET
			typical_ips = excluded.typical_ips,
			typical_geos = excluded.typical_geos,
			typical_hours = excluded.typical_hours,
			auth_methods = excluded.auth_methods,
			device_fingerprints = excluded.device_fingerprints,
			last_seen = excluded.last_seen`,
		bl.TenantID, bl.UserID, string(ips), string(geos), string(hours),
		string(methods), string(fingerprints), bl.LastSeen,
	)
	return err
}

// GetIdentityBaseline returns the baseline for a user, or nil if none exists.
func (db *DB) GetIdentityBaseline(tenantID int64, userID string) (*itdr.IdentityBaseline, error) {
	var bl itdr.IdentityBaseline
	var ips, geos, hours, methods, fingerprints string

	err := db.conn.QueryRow(`
		SELECT tenant_id, user_id, typical_ips, typical_geos, typical_hours,
			auth_methods, device_fingerprints, last_seen
		FROM itdr_baselines WHERE tenant_id = ? AND user_id = ?`,
		tenantID, userID).Scan(
		&bl.TenantID, &bl.UserID, &ips, &geos, &hours,
		&methods, &fingerprints, &bl.LastSeen,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	_ = json.Unmarshal([]byte(ips), &bl.TypicalIPs)
	_ = json.Unmarshal([]byte(geos), &bl.TypicalGeos)
	_ = json.Unmarshal([]byte(hours), &bl.TypicalHours)
	_ = json.Unmarshal([]byte(methods), &bl.AuthMethods)
	_ = json.Unmarshal([]byte(fingerprints), &bl.DeviceFingerprints)

	return &bl, nil
}
