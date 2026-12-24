package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/saintzeroday/zds-core/casemgmt"
)

// InsertCase creates a new investigative case.
func (db *DB) InsertCase(c *casemgmt.Case) (int64, error) {
	if c.TenantID == 0 {
		c.TenantID = 1
	}
	now := time.Now()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	c.UpdatedAt = now
	if c.Status == "" {
		c.Status = "open"
	}

	incidentIDs, _ := json.Marshal(c.IncidentIDs)
	findingIDs, _ := json.Marshal(c.FindingIDs)
	evidenceIDs, _ := json.Marshal(c.EvidenceIDs)
	tags, _ := json.Marshal(c.Tags)

	res, err := db.conn.Exec(`
		INSERT INTO cases (
			tenant_id, title, description, severity, status, priority,
			assigned_to, lead_analyst, category,
			incident_ids, finding_ids, evidence_ids, tags,
			sla_due_date, created_at, updated_at, resolved_at, closed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.TenantID, c.Title, c.Description, c.Severity, c.Status, c.Priority,
		c.AssignedTo, c.LeadAnalyst, c.Category,
		string(incidentIDs), string(findingIDs), string(evidenceIDs), string(tags),
		c.SLADueDate, c.CreatedAt, c.UpdatedAt, c.ResolvedAt, c.ClosedAt,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	c.ID = id
	return id, err
}

// ListCases returns all cases for a tenant, newest first.
func (db *DB) ListCases(tenantID int64) ([]casemgmt.Case, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, title, description, severity, status, priority,
			assigned_to, lead_analyst, category,
			incident_ids, finding_ids, evidence_ids, tags,
			sla_due_date, created_at, updated_at, resolved_at, closed_at
		FROM cases WHERE tenant_id = ? ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCaseRows(rows)
}

// GetCase returns a single case by ID, scoped to tenantID; returns nil if not
// found or owned by another tenant.
func (db *DB) GetCase(id, tenantID int64) (*casemgmt.Case, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, title, description, severity, status, priority,
			assigned_to, lead_analyst, category,
			incident_ids, finding_ids, evidence_ids, tags,
			sla_due_date, created_at, updated_at, resolved_at, closed_at
		FROM cases WHERE id = ? AND tenant_id = ?`, id, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cases, err := scanCaseRows(rows)
	if err != nil {
		return nil, err
	}
	if len(cases) == 0 {
		return nil, nil
	}
	return &cases[0], nil
}

// UpdateCaseStatus changes a case's status, stamping resolved_at/closed_at when
// it reaches those terminal states. Scoped to tenantID; a case owned by another
// tenant is left untouched.
func (db *DB) UpdateCaseStatus(id, tenantID int64, status string) error {
	now := time.Now()
	var resolvedAt, closedAt *time.Time
	switch status {
	case "resolved":
		resolvedAt = &now
	case "closed":
		closedAt = &now
	}
	_, err := db.conn.Exec(`
		UPDATE cases SET status = ?, updated_at = ?,
			resolved_at = COALESCE(resolved_at, ?),
			closed_at = COALESCE(closed_at, ?)
		WHERE id = ? AND tenant_id = ?`, status, now, resolvedAt, closedAt, id, tenantID)
	return err
}

func scanCaseRows(rows *sql.Rows) ([]casemgmt.Case, error) {
	var cases []casemgmt.Case
	for rows.Next() {
		var c casemgmt.Case
		var incidentIDs, findingIDs, evidenceIDs, tags string
		if err := rows.Scan(
			&c.ID, &c.TenantID, &c.Title, &c.Description, &c.Severity, &c.Status, &c.Priority,
			&c.AssignedTo, &c.LeadAnalyst, &c.Category,
			&incidentIDs, &findingIDs, &evidenceIDs, &tags,
			&c.SLADueDate, &c.CreatedAt, &c.UpdatedAt, &c.ResolvedAt, &c.ClosedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(incidentIDs), &c.IncidentIDs)
		_ = json.Unmarshal([]byte(findingIDs), &c.FindingIDs)
		_ = json.Unmarshal([]byte(evidenceIDs), &c.EvidenceIDs)
		_ = json.Unmarshal([]byte(tags), &c.Tags)
		cases = append(cases, c)
	}
	return cases, rows.Err()
}
