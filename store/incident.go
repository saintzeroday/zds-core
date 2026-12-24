package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// IncidentRow represents an incident as stored in SQLite.
type IncidentRow struct {
	ID             int64
	TenantID       int64
	Title          string
	Description    string
	Severity       string
	Status         string
	Category       string
	AssignedTo     string
	LeadAnalyst    string
	FindingIDs     string
	Tags           string
	DetectedAt     *time.Time
	AcknowledgedAt *time.Time
	ContainedAt    *time.Time
	ResolvedAt     *time.Time
	ClosedAt       *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// TimelineEntryRow represents a timeline entry as stored in SQLite.
type TimelineEntryRow struct {
	ID          int64
	IncidentID  int64
	Timestamp   time.Time
	Actor       string
	Action      string
	Description string
}

// InsertIncident creates a new incident and returns its ID.
func (db *DB) InsertIncident(tenantID int64, title, description, severity, category string) (int64, error) {
	now := time.Now()
	res, err := db.conn.Exec(`
		INSERT INTO incidents (tenant_id, title, description, severity, category, detected_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		tenantID, title, description, severity, category, now, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetIncident returns an incident by ID, scoped to tenantID. Returns nil if not
// found OR owned by a different tenant (cross-tenant access is indistinguishable
// from not-found, by design).
func (db *DB) GetIncident(id, tenantID int64) (*IncidentRow, error) {
	r := &IncidentRow{}
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, title, description, severity, status, category,
			assigned_to, lead_analyst, finding_ids, tags,
			detected_at, acknowledged_at, contained_at, resolved_at, closed_at,
			created_at, updated_at
		FROM incidents WHERE id = ? AND tenant_id = ?`, id, tenantID,
	).Scan(&r.ID, &r.TenantID, &r.Title, &r.Description, &r.Severity, &r.Status, &r.Category,
		&r.AssignedTo, &r.LeadAnalyst, &r.FindingIDs, &r.Tags,
		&r.DetectedAt, &r.AcknowledgedAt, &r.ContainedAt, &r.ResolvedAt, &r.ClosedAt,
		&r.CreatedAt, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// ListIncidents returns all incidents for a tenant.
func (db *DB) ListIncidents(tenantID int64) ([]IncidentRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, title, description, severity, status, category,
			assigned_to, lead_analyst, finding_ids, tags,
			detected_at, acknowledged_at, contained_at, resolved_at, closed_at,
			created_at, updated_at
		FROM incidents WHERE tenant_id = ? ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []IncidentRow
	for rows.Next() {
		var r IncidentRow
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Title, &r.Description, &r.Severity, &r.Status, &r.Category,
			&r.AssignedTo, &r.LeadAnalyst, &r.FindingIDs, &r.Tags,
			&r.DetectedAt, &r.AcknowledgedAt, &r.ContainedAt, &r.ResolvedAt, &r.ClosedAt,
			&r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListIncidentsByStatus returns all incidents for a tenant with the given status.
func (db *DB) ListIncidentsByStatus(tenantID int64, status string) ([]IncidentRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, title, description, severity, status, category,
			assigned_to, lead_analyst, finding_ids, tags,
			detected_at, acknowledged_at, contained_at, resolved_at, closed_at,
			created_at, updated_at
		FROM incidents WHERE tenant_id = ? AND status = ? ORDER BY created_at DESC`, tenantID, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []IncidentRow
	for rows.Next() {
		var r IncidentRow
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Title, &r.Description, &r.Severity, &r.Status, &r.Category,
			&r.AssignedTo, &r.LeadAnalyst, &r.FindingIDs, &r.Tags,
			&r.DetectedAt, &r.AcknowledgedAt, &r.ContainedAt, &r.ResolvedAt, &r.ClosedAt,
			&r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// statusColumnMap maps incident status values to their timestamp column.
// Only statuses in this map get a timestamp update; all others just set status.
var statusColumnMap = map[string]string{
	"investigating": "acknowledged_at",
	"containing":    "contained_at",
	"eradicating":   "contained_at",
	"resolved":      "resolved_at",
	"recovering":    "resolved_at",
	"closed":        "closed_at",
}

// validIncidentStatuses is the set of allowed incident status values.
var validIncidentStatuses = map[string]bool{
	"open": true, "investigating": true, "containing": true,
	"eradicating": true, "resolved": true, "recovering": true, "closed": true,
}

// UpdateIncidentStatus transitions an incident to a new status and records
// the appropriate timestamp for the transition.
func (db *DB) UpdateIncidentStatus(id, tenantID int64, status string) error {
	if !validIncidentStatuses[status] {
		return fmt.Errorf("invalid incident status: %q", status)
	}

	now := time.Now()

	col, hasTimestamp := statusColumnMap[status]
	if !hasTimestamp {
		// open or unknown — just update status + updated_at
		_, err := db.conn.Exec(`UPDATE incidents SET status = ?, updated_at = ? WHERE id = ? AND tenant_id = ?`, status, now, id, tenantID)
		return err
	}

	// Use parameterized query for status value; column name comes from the
	// hard-coded statusColumnMap above, never from user input.
	query := `UPDATE incidents SET status = ?, ` + col + ` = ?, updated_at = ? WHERE id = ? AND tenant_id = ?`
	_, err := db.conn.Exec(query, status, now, now, id, tenantID)
	return err
}

// AddIncidentFinding appends a finding ID to the incident's finding_ids JSON array.
func (db *DB) AddIncidentFinding(incidentID, findingID int64) error {
	// Read current finding_ids.
	var raw string
	err := db.conn.QueryRow(`SELECT finding_ids FROM incidents WHERE id = ?`, incidentID).Scan(&raw)
	if err != nil {
		return err
	}

	var ids []int64
	if raw != "" && raw != "[]" {
		if err := json.Unmarshal([]byte(raw), &ids); err != nil {
			return fmt.Errorf("parsing finding_ids: %w", err)
		}
	}

	// Check for duplicate.
	for _, existing := range ids {
		if existing == findingID {
			return nil
		}
	}

	ids = append(ids, findingID)
	data, err := json.Marshal(ids)
	if err != nil {
		return err
	}

	_, err = db.conn.Exec(`UPDATE incidents SET finding_ids = ?, updated_at = ? WHERE id = ?`,
		string(data), time.Now(), incidentID)
	return err
}

// InsertTimelineEntry adds a timeline entry for an incident and returns its ID.
func (db *DB) InsertTimelineEntry(incidentID int64, actor, action, description string) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO incident_timeline (incident_id, actor, action, description)
		VALUES (?, ?, ?, ?)`,
		incidentID, actor, action, description,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListTimelineEntries returns all timeline entries for an incident in chronological order.
func (db *DB) ListTimelineEntries(incidentID int64) ([]TimelineEntryRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, incident_id, timestamp, actor, action, description
		FROM incident_timeline WHERE incident_id = ? ORDER BY timestamp ASC`, incidentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TimelineEntryRow
	for rows.Next() {
		var r TimelineEntryRow
		if err := rows.Scan(&r.ID, &r.IncidentID, &r.Timestamp, &r.Actor, &r.Action, &r.Description); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
