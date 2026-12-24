package store

import (
	"database/sql"
	"time"
)

// ThreatFeedRow represents a threat feed record in the database.
type ThreatFeedRow struct {
	ID                  int64
	TenantID            int64
	Name                string
	FeedType            string
	URL                 string
	Enabled             bool
	PollIntervalMinutes int
	LastPollAt          *time.Time
	IOCCount            int
	Description         string
	CreatedAt           time.Time
}

// ThreatIOCRow represents a threat IOC record in the database.
type ThreatIOCRow struct {
	ID           int64
	TenantID     int64
	IOCType      string
	Value        string
	Source       string
	Severity     string
	FirstSeen    time.Time
	LastSeen     time.Time
	Tags         string
	ThreatActors string
	Campaigns    string
	Confidence   float64
	Active       bool
	Description  string
}

// InsertThreatFeed creates a new threat feed record.
func (db *DB) InsertThreatFeed(tenantID int64, name, feedType, url, description string, pollInterval int) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO threat_feeds (tenant_id, name, feed_type, url, description, poll_interval_minutes)
		VALUES (?, ?, ?, ?, ?, ?)`,
		tenantID, name, feedType, url, description, pollInterval)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetThreatFeed returns a single threat feed by ID, scoped to tenantID; returns
// nil if not found or owned by another tenant.
func (db *DB) GetThreatFeed(id, tenantID int64) (*ThreatFeedRow, error) {
	row := db.conn.QueryRow(`
		SELECT id, tenant_id, name, feed_type, url, enabled, poll_interval_minutes,
		       last_poll_at, ioc_count, description, created_at
		FROM threat_feeds WHERE id = ? AND tenant_id = ?`, id, tenantID)
	return scanThreatFeedRow(row)
}

// ListThreatFeeds returns all threat feeds for a tenant.
func (db *DB) ListThreatFeeds(tenantID int64) ([]ThreatFeedRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, name, feed_type, url, enabled, poll_interval_minutes,
		       last_poll_at, ioc_count, description, created_at
		FROM threat_feeds WHERE tenant_id = ? ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanThreatFeedRows(rows)
}

// ListEnabledThreatFeeds returns all enabled threat feeds for a tenant.
func (db *DB) ListEnabledThreatFeeds(tenantID int64) ([]ThreatFeedRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, name, feed_type, url, enabled, poll_interval_minutes,
		       last_poll_at, ioc_count, description, created_at
		FROM threat_feeds WHERE tenant_id = ? AND enabled = 1 ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanThreatFeedRows(rows)
}

// ListAllEnabledThreatFeeds returns all enabled threat feeds across all tenants.
func (db *DB) ListAllEnabledThreatFeeds() ([]ThreatFeedRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, name, feed_type, url, enabled, poll_interval_minutes,
		       last_poll_at, ioc_count, description, created_at
		FROM threat_feeds WHERE enabled = 1 ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanThreatFeedRows(rows)
}

// UpdateThreatFeedLastPoll updates the last poll timestamp and IOC count for a feed.
func (db *DB) UpdateThreatFeedLastPoll(id int64, pollTime time.Time, iocCount int) error {
	_, err := db.conn.Exec(`
		UPDATE threat_feeds SET last_poll_at = ?, ioc_count = ? WHERE id = ?`,
		pollTime, iocCount, id)
	return err
}

// DeleteThreatFeed removes a threat feed by ID, scoped to tenantID; a feed
// owned by another tenant is not deleted.
func (db *DB) DeleteThreatFeed(id, tenantID int64) error {
	_, err := db.conn.Exec(`DELETE FROM threat_feeds WHERE id = ? AND tenant_id = ?`, id, tenantID)
	return err
}

// InsertThreatIOC inserts a new threat IOC, deduplicating by type+value.
// If a duplicate exists, updates last_seen and merges metadata.
func (db *DB) InsertThreatIOC(tenantID int64, iocType, value, source, severity string, tags, threatActors, campaigns string, confidence float64) (int64, error) {
	now := time.Now()

	// Check for existing record by type+value within tenant.
	var existingID int64
	err := db.conn.QueryRow(`
		SELECT id FROM threat_iocs WHERE tenant_id = ? AND ioc_type = ? AND value = ?`,
		tenantID, iocType, value).Scan(&existingID)

	if err == sql.ErrNoRows {
		// Insert new record.
		res, err := db.conn.Exec(`
			INSERT INTO threat_iocs (tenant_id, ioc_type, value, source, severity, tags, threat_actors, campaigns, confidence)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			tenantID, iocType, value, source, severity, tags, threatActors, campaigns, confidence)
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}
	if err != nil {
		return 0, err
	}

	// Update existing record's last_seen.
	_, err = db.conn.Exec(`
		UPDATE threat_iocs SET last_seen = ?, active = 1 WHERE id = ?`, now, existingID)
	if err != nil {
		return 0, err
	}
	return existingID, nil
}

// GetThreatIOC returns a single threat IOC by ID, scoped to tenantID; returns
// nil if not found or owned by another tenant.
func (db *DB) GetThreatIOC(id, tenantID int64) (*ThreatIOCRow, error) {
	row := db.conn.QueryRow(`
		SELECT id, tenant_id, ioc_type, value, source, severity,
		       first_seen, last_seen, tags, threat_actors, campaigns,
		       confidence, active, description
		FROM threat_iocs WHERE id = ? AND tenant_id = ?`, id, tenantID)
	return scanThreatIOCRow(row)
}

// LookupThreatIOCByValue finds an active IOC by type and value within a tenant.
func (db *DB) LookupThreatIOCByValue(tenantID int64, iocType, value string) (*ThreatIOCRow, error) {
	row := db.conn.QueryRow(`
		SELECT id, tenant_id, ioc_type, value, source, severity,
		       first_seen, last_seen, tags, threat_actors, campaigns,
		       confidence, active, description
		FROM threat_iocs WHERE tenant_id = ? AND ioc_type = ? AND value = ? AND active = 1`,
		tenantID, iocType, value)
	r, err := scanThreatIOCRow(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return r, err
}

// SearchThreatIOCs searches threat IOCs with optional filters.
func (db *DB) SearchThreatIOCs(tenantID int64, iocType, source, severity string, activeOnly bool, limit int) ([]ThreatIOCRow, error) {
	query := `SELECT id, tenant_id, ioc_type, value, source, severity,
	                 first_seen, last_seen, tags, threat_actors, campaigns,
	                 confidence, active, description
	          FROM threat_iocs WHERE tenant_id = ?`
	args := []interface{}{tenantID}

	if iocType != "" {
		query += ` AND ioc_type = ?`
		args = append(args, iocType)
	}
	if source != "" {
		query += ` AND source LIKE ?`
		args = append(args, "%"+source+"%")
	}
	if severity != "" {
		query += ` AND severity = ?`
		args = append(args, severity)
	}
	if activeOnly {
		query += ` AND active = 1`
	}
	query += ` ORDER BY last_seen DESC`
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}

	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []ThreatIOCRow
	for rows.Next() {
		r, err := scanThreatIOCFromRows(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, *r)
	}
	return results, rows.Err()
}

// DeactivateThreatIOC marks a threat IOC as inactive.
func (db *DB) DeactivateThreatIOC(id int64) error {
	_, err := db.conn.Exec(`UPDATE threat_iocs SET active = 0 WHERE id = ?`, id)
	return err
}

// ThreatIOCStats returns aggregate statistics across both threat_iocs (tenant-
// scoped, from threatintel poll) and iocs (global, from vuln sync-* feeds).
func (db *DB) ThreatIOCStats(tenantID int64) (total, active int, byType map[string]int, err error) {
	err = db.conn.QueryRow(`
		SELECT COUNT(*) FROM (
			SELECT id FROM threat_iocs WHERE tenant_id = ?
			UNION ALL
			SELECT id FROM iocs
		)`, tenantID).Scan(&total)
	if err != nil {
		return
	}
	err = db.conn.QueryRow(`
		SELECT COUNT(*) FROM (
			SELECT id FROM threat_iocs WHERE tenant_id = ? AND active = 1
			UNION ALL
			SELECT id FROM iocs WHERE active = 1
		)`, tenantID).Scan(&active)
	if err != nil {
		return
	}

	byType = make(map[string]int)
	rows, err := db.conn.Query(`
		SELECT ioc_type, SUM(cnt) FROM (
			SELECT ioc_type, COUNT(*) AS cnt FROM threat_iocs WHERE tenant_id = ? GROUP BY ioc_type
			UNION ALL
			SELECT type AS ioc_type, COUNT(*) AS cnt FROM iocs GROUP BY type
		) GROUP BY ioc_type`, tenantID)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var t string
		var c int
		if err = rows.Scan(&t, &c); err != nil {
			return
		}
		byType[t] = c
	}
	err = rows.Err()
	return
}

func scanThreatFeedRow(row *sql.Row) (*ThreatFeedRow, error) {
	var f ThreatFeedRow
	var enabled int
	var lastPoll sql.NullTime
	err := row.Scan(&f.ID, &f.TenantID, &f.Name, &f.FeedType, &f.URL,
		&enabled, &f.PollIntervalMinutes, &lastPoll, &f.IOCCount,
		&f.Description, &f.CreatedAt)
	if err != nil {
		return nil, err
	}
	f.Enabled = enabled != 0
	if lastPoll.Valid {
		f.LastPollAt = &lastPoll.Time
	}
	return &f, nil
}

func scanThreatFeedRows(rows *sql.Rows) ([]ThreatFeedRow, error) {
	var feeds []ThreatFeedRow
	for rows.Next() {
		var f ThreatFeedRow
		var enabled int
		var lastPoll sql.NullTime
		err := rows.Scan(&f.ID, &f.TenantID, &f.Name, &f.FeedType, &f.URL,
			&enabled, &f.PollIntervalMinutes, &lastPoll, &f.IOCCount,
			&f.Description, &f.CreatedAt)
		if err != nil {
			return nil, err
		}
		f.Enabled = enabled != 0
		if lastPoll.Valid {
			f.LastPollAt = &lastPoll.Time
		}
		feeds = append(feeds, f)
	}
	return feeds, rows.Err()
}

func scanThreatIOCRow(row *sql.Row) (*ThreatIOCRow, error) {
	var r ThreatIOCRow
	var active int
	err := row.Scan(&r.ID, &r.TenantID, &r.IOCType, &r.Value, &r.Source, &r.Severity,
		&r.FirstSeen, &r.LastSeen, &r.Tags, &r.ThreatActors, &r.Campaigns,
		&r.Confidence, &active, &r.Description)
	if err != nil {
		return nil, err
	}
	r.Active = active != 0
	return &r, nil
}

func scanThreatIOCFromRows(rows *sql.Rows) (*ThreatIOCRow, error) {
	var r ThreatIOCRow
	var active int
	err := rows.Scan(&r.ID, &r.TenantID, &r.IOCType, &r.Value, &r.Source, &r.Severity,
		&r.FirstSeen, &r.LastSeen, &r.Tags, &r.ThreatActors, &r.Campaigns,
		&r.Confidence, &active, &r.Description)
	if err != nil {
		return nil, err
	}
	r.Active = active != 0
	return &r, nil
}
