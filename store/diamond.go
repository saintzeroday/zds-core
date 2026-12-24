package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// DiamondEventRow represents a diamond model event as stored in SQLite.
type DiamondEventRow struct {
	ID             int64     `json:"id"`
	TenantID       int64     `json:"tenant_id"`
	ThreadID       int64     `json:"thread_id"`
	Timestamp      time.Time `json:"timestamp"`
	Phase          string    `json:"phase"`
	Adversary      string    `json:"adversary"`
	Infrastructure string    `json:"infrastructure"`
	Capability     string    `json:"capability"`
	Victim         string    `json:"victim"`
	TechniqueIDs   string    `json:"technique_ids"`
	SourceType     string    `json:"source_type"`
	SourceID       int64     `json:"source_id"`
	Confidence     float64   `json:"confidence"`
	Notes          string    `json:"notes"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
}

// ActivityThreadRow represents an activity thread as stored in SQLite.
type ActivityThreadRow struct {
	ID          int64     `json:"id"`
	TenantID    int64     `json:"tenant_id"`
	Name        string    `json:"name"`
	Adversary   string    `json:"adversary"`
	Campaign    string    `json:"campaign"`
	Status      string    `json:"status"`
	Confidence  float64   `json:"confidence"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	IncidentIDs string    `json:"incident_ids"`
	EventCount  int       `json:"event_count"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// InsertDiamondEvent creates a new diamond event and returns its ID.
func (db *DB) InsertDiamondEvent(tenantID, threadID int64, ts time.Time, phase, adversary, infrastructure, capability, victim, techniqueIDs, sourceType string, sourceID int64, confidence float64, notes, createdBy string) (int64, error) {
	now := time.Now()
	res, err := db.conn.Exec(`
		INSERT INTO diamond_events (tenant_id, thread_id, timestamp, phase, adversary, infrastructure, capability, victim, technique_ids, source_type, source_id, confidence, notes, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tenantID, threadID, ts, phase, adversary, infrastructure, capability, victim, techniqueIDs, sourceType, sourceID, confidence, notes, createdBy, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetDiamondEvent returns a diamond event by ID, scoped to tenantID; returns
// nil if not found or owned by another tenant.
func (db *DB) GetDiamondEvent(id, tenantID int64) (*DiamondEventRow, error) {
	r := &DiamondEventRow{}
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, thread_id, timestamp, phase, adversary, infrastructure, capability, victim, technique_ids, source_type, source_id, confidence, notes, created_by, created_at
		FROM diamond_events WHERE id = ? AND tenant_id = ?`, id, tenantID,
	).Scan(&r.ID, &r.TenantID, &r.ThreadID, &r.Timestamp, &r.Phase, &r.Adversary, &r.Infrastructure, &r.Capability, &r.Victim, &r.TechniqueIDs, &r.SourceType, &r.SourceID, &r.Confidence, &r.Notes, &r.CreatedBy, &r.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// ListDiamondEvents returns diamond events for a tenant, limited by count.
// Pass limit=0 for no limit.
func (db *DB) ListDiamondEvents(tenantID int64, limit int) ([]DiamondEventRow, error) {
	q := `SELECT id, tenant_id, thread_id, timestamp, phase, adversary, infrastructure, capability, victim, technique_ids, source_type, source_id, confidence, notes, created_by, created_at
		FROM diamond_events WHERE tenant_id = ? ORDER BY timestamp DESC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	return db.scanDiamondEvents(db.conn.Query(q, tenantID))
}

// ListDiamondEventsByThread returns all events for a thread, scoped to tenantID
// so a thread id from another customer yields nothing.
func (db *DB) ListDiamondEventsByThread(threadID, tenantID int64) ([]DiamondEventRow, error) {
	return db.scanDiamondEvents(db.conn.Query(`
		SELECT id, tenant_id, thread_id, timestamp, phase, adversary, infrastructure, capability, victim, technique_ids, source_type, source_id, confidence, notes, created_by, created_at
		FROM diamond_events WHERE thread_id = ? AND tenant_id = ? ORDER BY timestamp ASC`, threadID, tenantID))
}

// ListDiamondEventsByPhase returns events for a tenant filtered by kill chain phase.
func (db *DB) ListDiamondEventsByPhase(tenantID int64, phase string) ([]DiamondEventRow, error) {
	return db.scanDiamondEvents(db.conn.Query(`
		SELECT id, tenant_id, thread_id, timestamp, phase, adversary, infrastructure, capability, victim, technique_ids, source_type, source_id, confidence, notes, created_by, created_at
		FROM diamond_events WHERE tenant_id = ? AND phase = ? ORDER BY timestamp DESC`, tenantID, phase))
}

// ListDiamondEventsByAdversary returns events for a tenant filtered by adversary.
func (db *DB) ListDiamondEventsByAdversary(tenantID int64, adversary string) ([]DiamondEventRow, error) {
	return db.scanDiamondEvents(db.conn.Query(`
		SELECT id, tenant_id, thread_id, timestamp, phase, adversary, infrastructure, capability, victim, technique_ids, source_type, source_id, confidence, notes, created_by, created_at
		FROM diamond_events WHERE tenant_id = ? AND adversary = ? ORDER BY timestamp DESC`, tenantID, adversary))
}

// DeleteDiamondEvent removes a diamond event by ID, scoped to tenantID; a row
// owned by another tenant is not deleted.
func (db *DB) DeleteDiamondEvent(id, tenantID int64) error {
	_, err := db.conn.Exec(`DELETE FROM diamond_events WHERE id = ? AND tenant_id = ?`, id, tenantID)
	return err
}

func (db *DB) scanDiamondEvents(rows *sql.Rows, err error) ([]DiamondEventRow, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DiamondEventRow
	for rows.Next() {
		var r DiamondEventRow
		if err := rows.Scan(&r.ID, &r.TenantID, &r.ThreadID, &r.Timestamp, &r.Phase, &r.Adversary, &r.Infrastructure, &r.Capability, &r.Victim, &r.TechniqueIDs, &r.SourceType, &r.SourceID, &r.Confidence, &r.Notes, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// InsertActivityThread creates a new activity thread and returns its ID.
func (db *DB) InsertActivityThread(tenantID int64, name, adversary, campaign string) (int64, error) {
	now := time.Now()
	res, err := db.conn.Exec(`
		INSERT INTO activity_threads (tenant_id, name, adversary, campaign, first_seen, last_seen, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		tenantID, name, adversary, campaign, now, now, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetActivityThread returns an activity thread by ID, scoped to tenantID;
// returns nil if not found or owned by another tenant.
func (db *DB) GetActivityThread(id, tenantID int64) (*ActivityThreadRow, error) {
	r := &ActivityThreadRow{}
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, name, adversary, campaign, status, confidence, first_seen, last_seen, incident_ids, event_count, created_at, updated_at
		FROM activity_threads WHERE id = ? AND tenant_id = ?`, id, tenantID,
	).Scan(&r.ID, &r.TenantID, &r.Name, &r.Adversary, &r.Campaign, &r.Status, &r.Confidence, &r.FirstSeen, &r.LastSeen, &r.IncidentIDs, &r.EventCount, &r.CreatedAt, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// ListActivityThreads returns all activity threads for a tenant.
func (db *DB) ListActivityThreads(tenantID int64) ([]ActivityThreadRow, error) {
	return db.scanActivityThreads(db.conn.Query(`
		SELECT id, tenant_id, name, adversary, campaign, status, confidence, first_seen, last_seen, incident_ids, event_count, created_at, updated_at
		FROM activity_threads WHERE tenant_id = ? ORDER BY last_seen DESC`, tenantID))
}

// ListActiveThreads returns activity threads with status "active" for a tenant.
func (db *DB) ListActiveThreads(tenantID int64) ([]ActivityThreadRow, error) {
	return db.scanActivityThreads(db.conn.Query(`
		SELECT id, tenant_id, name, adversary, campaign, status, confidence, first_seen, last_seen, incident_ids, event_count, created_at, updated_at
		FROM activity_threads WHERE tenant_id = ? AND status = 'active' ORDER BY last_seen DESC`, tenantID))
}

// UpdateThreadStatus changes the status of an activity thread, scoped to
// tenantID; a thread owned by another tenant is not modified.
func (db *DB) UpdateThreadStatus(id int64, status string, tenantID int64) error {
	_, err := db.conn.Exec(`UPDATE activity_threads SET status = ?, updated_at = ? WHERE id = ? AND tenant_id = ?`,
		status, time.Now(), id, tenantID)
	return err
}

// LinkIncidentToThread appends an incident ID to the thread's incident_ids JSON
// array, scoped to tenantID (a thread owned by another tenant is not found).
func (db *DB) LinkIncidentToThread(threadID, incidentID, tenantID int64) error {
	var raw string
	err := db.conn.QueryRow(`SELECT incident_ids FROM activity_threads WHERE id = ? AND tenant_id = ?`, threadID, tenantID).Scan(&raw)
	if err != nil {
		return err
	}

	var ids []int64
	if raw != "" && raw != "[]" {
		if err := json.Unmarshal([]byte(raw), &ids); err != nil {
			return fmt.Errorf("parsing incident_ids: %w", err)
		}
	}

	for _, existing := range ids {
		if existing == incidentID {
			return nil
		}
	}

	ids = append(ids, incidentID)
	data, err := json.Marshal(ids)
	if err != nil {
		return err
	}

	_, err = db.conn.Exec(`UPDATE activity_threads SET incident_ids = ?, updated_at = ? WHERE id = ? AND tenant_id = ?`,
		string(data), time.Now(), threadID, tenantID)
	return err
}

// UpdateThreadTimestamps recalculates first_seen, last_seen, and event_count
// for a thread based on its events, scoped to tenantID.
func (db *DB) UpdateThreadTimestamps(threadID, tenantID int64) error {
	var count int
	var firstSeen, lastSeen string

	err := db.conn.QueryRow(`
		SELECT COUNT(*), COALESCE(MIN(timestamp), datetime('now')), COALESCE(MAX(timestamp), datetime('now'))
		FROM diamond_events WHERE thread_id = ? AND tenant_id = ?`, threadID, tenantID,
	).Scan(&count, &firstSeen, &lastSeen)
	if err != nil {
		return err
	}

	_, err = db.conn.Exec(`
		UPDATE activity_threads SET first_seen = ?, last_seen = ?, event_count = ?, updated_at = ? WHERE id = ? AND tenant_id = ?`,
		firstSeen, lastSeen, count, time.Now(), threadID, tenantID)
	return err
}

func (db *DB) scanActivityThreads(rows *sql.Rows, err error) ([]ActivityThreadRow, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ActivityThreadRow
	for rows.Next() {
		var r ActivityThreadRow
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Name, &r.Adversary, &r.Campaign, &r.Status, &r.Confidence, &r.FirstSeen, &r.LastSeen, &r.IncidentIDs, &r.EventCount, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
