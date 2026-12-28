package store

import "time"

// AuditEventRow represents a row from the audit_events table.
type AuditEventRow struct {
	ID         int64     `json:"id"`
	TenantID   int64     `json:"tenant_id"`
	Timestamp  time.Time `json:"timestamp"`
	Action     string    `json:"action"`
	UserID     string    `json:"user_id"`
	Username   string    `json:"username"`
	IPAddress  string    `json:"ip_address"`
	Resource   string    `json:"resource"`
	ResourceID string    `json:"resource_id"`
	Detail     string    `json:"detail"`
	Success    bool      `json:"success"`
	Metadata   string    `json:"metadata"`
}

// InsertAuditEvent inserts a new audit event and returns its ID.
func (db *DB) InsertAuditEvent(tenantID int64, action, userID, username, ipAddr, resource, resourceID, detail string, success bool, metadata string) (int64, error) {
	return db.InsertAuditEventWithTime(tenantID, time.Now().UTC().Truncate(time.Second), action, userID, username, ipAddr, resource, resourceID, detail, success, metadata)
}

// InsertAuditEventWithTime inserts a new audit event with an explicit UTC timestamp.
func (db *DB) InsertAuditEventWithTime(tenantID int64, ts time.Time, action, userID, username, ipAddr, resource, resourceID, detail string, success bool, metadata string) (int64, error) {
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	ts = ts.UTC().Truncate(time.Second)
	res, err := db.conn.Exec(`
		INSERT INTO audit_events (tenant_id, timestamp, action, user_id, username, ip_address, resource, resource_id, detail, success, metadata)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tenantID, ts, action, userID, username, ipAddr, resource, resourceID, detail, success, metadata,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListAuditEvents returns audit events for a tenant ordered by timestamp descending.
// If limit is 0, all events are returned.
func (db *DB) ListAuditEvents(tenantID int64, limit int) ([]AuditEventRow, error) {
	q := `SELECT id, tenant_id, timestamp, action, user_id, username, ip_address,
		resource, resource_id, detail, success, metadata
		FROM audit_events WHERE tenant_id = ? ORDER BY timestamp DESC`
	if limit > 0 {
		q += ` LIMIT ?`
		return db.queryAuditEvents(q, tenantID, limit)
	}
	return db.queryAuditEvents(q, tenantID)
}

// ListAuditEventsByUser returns audit events for a specific user in a tenant.
func (db *DB) ListAuditEventsByUser(tenantID int64, userID string, limit int) ([]AuditEventRow, error) {
	q := `SELECT id, tenant_id, timestamp, action, user_id, username, ip_address,
		resource, resource_id, detail, success, metadata
		FROM audit_events WHERE tenant_id = ? AND user_id = ? ORDER BY timestamp DESC`
	if limit > 0 {
		q += ` LIMIT ?`
		return db.queryAuditEvents(q, tenantID, userID, limit)
	}
	return db.queryAuditEvents(q, tenantID, userID)
}

// ListAuditEventsByAction returns audit events for a specific action in a tenant.
func (db *DB) ListAuditEventsByAction(tenantID int64, action string, limit int) ([]AuditEventRow, error) {
	q := `SELECT id, tenant_id, timestamp, action, user_id, username, ip_address,
		resource, resource_id, detail, success, metadata
		FROM audit_events WHERE tenant_id = ? AND action = ? ORDER BY timestamp DESC`
	if limit > 0 {
		q += ` LIMIT ?`
		return db.queryAuditEvents(q, tenantID, action, limit)
	}
	return db.queryAuditEvents(q, tenantID, action)
}

// ListAuditEventsByTimeRange returns audit events within a time range for a tenant.
func (db *DB) ListAuditEventsByTimeRange(tenantID int64, from, to time.Time) ([]AuditEventRow, error) {
	q := `SELECT id, tenant_id, timestamp, action, user_id, username, ip_address,
		resource, resource_id, detail, success, metadata
		FROM audit_events WHERE tenant_id = ? AND timestamp >= ? AND timestamp <= ? ORDER BY timestamp DESC`
	return db.queryAuditEvents(q, tenantID, from.UTC().Format("2006-01-02 15:04:05"), to.UTC().Format("2006-01-02 15:04:05"))
}

// AuditEventSummary returns aggregate counts for a tenant's audit events.
func (db *DB) AuditEventSummary(tenantID int64) (totalEvents, failedEvents, uniqueUsers int, err error) {
	err = db.conn.QueryRow(`
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE success = 0),
			COUNT(DISTINCT user_id)
		FROM audit_events WHERE tenant_id = ?`, tenantID,
	).Scan(&totalEvents, &failedEvents, &uniqueUsers)
	return
}

// queryAuditEvents is a helper that executes a query and scans audit event rows.
func (db *DB) queryAuditEvents(query string, args ...any) ([]AuditEventRow, error) {
	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []AuditEventRow
	for rows.Next() {
		var e AuditEventRow
		if err := rows.Scan(&e.ID, &e.TenantID, &e.Timestamp, &e.Action, &e.UserID, &e.Username,
			&e.IPAddress, &e.Resource, &e.ResourceID, &e.Detail, &e.Success, &e.Metadata); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}
