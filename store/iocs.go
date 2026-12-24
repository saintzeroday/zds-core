package store

import (
	"database/sql"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// InsertIOC inserts a new IOC record. Returns the new row ID.
func (db *DB) InsertIOC(ioc *model.IOC) (int64, error) {
	now := time.Now()
	if ioc.FirstSeen.IsZero() {
		ioc.FirstSeen = now
	}
	if ioc.LastSeen.IsZero() {
		ioc.LastSeen = now
	}
	res, err := db.conn.Exec(`
		INSERT INTO iocs (type, value, source, severity, first_seen, last_seen, tags, active)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ioc.Type, ioc.Value, ioc.Source, ioc.Severity,
		ioc.FirstSeen, ioc.LastSeen, ioc.Tags, boolToInt(ioc.Active),
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpsertIOC inserts a new IOC or updates a duplicate (type, value).
//
// A duplicate import carries the source's activation state forward, except
// that an existing quarantined IOC remains inactive until an explicit review
// removes its quarantine tag. This keeps a repeated blocklist import from
// turning a safety-held indicator back on.
func (db *DB) UpsertIOC(ioc *model.IOC) (int64, error) {
	now := time.Now()
	if ioc.FirstSeen.IsZero() {
		ioc.FirstSeen = now
	}
	if ioc.LastSeen.IsZero() {
		ioc.LastSeen = now
	}

	// Check for existing record.
	var existing model.IOC
	var active int
	err := db.conn.QueryRow(`
		SELECT id, type, value, source, severity, first_seen, last_seen, tags, active
		FROM iocs WHERE type = ? AND value = ?`,
		ioc.Type, ioc.Value,
	).Scan(&existing.ID, &existing.Type, &existing.Value, &existing.Source,
		&existing.Severity, &existing.FirstSeen, &existing.LastSeen,
		&existing.Tags, &active)

	if err == sql.ErrNoRows {
		return db.InsertIOC(ioc)
	}
	if err != nil {
		return 0, err
	}

	// Update LastSeen, merge tags, keep source if new one differs.
	mergedTags := mergeTags(existing.Tags, ioc.Tags)
	mergedSource := existing.Source
	if ioc.Source != "" && !strings.Contains(existing.Source, ioc.Source) {
		if mergedSource == "" {
			mergedSource = ioc.Source
		} else {
			mergedSource = mergedSource + "," + ioc.Source
		}
	}
	activeState := ioc.Active
	if hasIOCTag(existing.Tags, "quarantined") {
		activeState = false
	}

	_, err = db.conn.Exec(`
		UPDATE iocs SET last_seen = ?, tags = ?, source = ?, active = ? WHERE id = ?`,
		now, mergedTags, mergedSource, boolToInt(activeState), existing.ID)
	if err != nil {
		return 0, err
	}
	return existing.ID, nil
}

func hasIOCTag(tags, want string) bool {
	for _, tag := range strings.Split(tags, ",") {
		if strings.TrimSpace(tag) == want {
			return true
		}
	}
	return false
}

// ListIOCsByType returns all IOCs of a given type (ip, domain, hash, url).
func (db *DB) ListIOCsByType(iocType string) ([]model.IOC, error) {
	rows, err := db.conn.Query(`
		SELECT id, type, value, source, severity, first_seen, last_seen, tags, active
		FROM iocs WHERE type = ? ORDER BY last_seen DESC`, iocType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIOCRows(rows)
}

// ListIOCsBySource returns all IOCs from a given source.
func (db *DB) ListIOCsBySource(source string) ([]model.IOC, error) {
	rows, err := db.conn.Query(`
		SELECT id, type, value, source, severity, first_seen, last_seen, tags, active
		FROM iocs WHERE source LIKE ? ORDER BY last_seen DESC`,
		"%"+source+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIOCRows(rows)
}

// SearchIOCs searches IOC values by substring match.
func (db *DB) SearchIOCs(query string) ([]model.IOC, error) {
	rows, err := db.conn.Query(`
		SELECT id, type, value, source, severity, first_seen, last_seen, tags, active
		FROM iocs WHERE value LIKE ? ORDER BY last_seen DESC`,
		"%"+query+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIOCRows(rows)
}

// DeleteExpiredIOCs removes IOCs that haven't been seen since the given cutoff.
func (db *DB) DeleteExpiredIOCs(cutoff time.Time) (int64, error) {
	res, err := db.conn.Exec(`DELETE FROM iocs WHERE last_seen < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func scanIOCRows(rows *sql.Rows) ([]model.IOC, error) {
	var iocs []model.IOC
	for rows.Next() {
		var ioc model.IOC
		var active int
		if err := rows.Scan(
			&ioc.ID, &ioc.Type, &ioc.Value, &ioc.Source,
			&ioc.Severity, &ioc.FirstSeen, &ioc.LastSeen,
			&ioc.Tags, &active,
		); err != nil {
			return nil, err
		}
		ioc.Active = active != 0
		iocs = append(iocs, ioc)
	}
	return iocs, rows.Err()
}

// MatchFindingsAgainstIOCs checks all assets and findings for a tenant against
// active IOCs. Returns matches for IP-based, CVE-based, and domain correlations.
func (db *DB) MatchFindingsAgainstIOCs(tenantID int64) ([]model.IOCMatch, error) {
	rows, err := db.conn.Query(`
		SELECT match_type, f.id, a.id, a.ip_address,
			i.id, i.type, i.value, i.source, i.severity,
			i.first_seen, i.last_seen, i.tags, i.active
		FROM (
			SELECT 'ip' AS match_type, f.id AS fid, f.asset_id
			FROM findings f
			JOIN assets a ON f.asset_id = a.id
			JOIN iocs i ON i.type = 'ip' AND i.value = a.ip_address AND i.active = 1
			WHERE f.tenant_id = ? AND f.state = 'open'

			UNION ALL

			SELECT 'cve' AS match_type, f.id AS fid, f.asset_id
			FROM findings f
			JOIN iocs i ON i.active = 1
				AND f.cve_id != ''
				AND (i.value = f.cve_id OR i.tags LIKE '%' || f.cve_id || '%')
			WHERE f.tenant_id = ? AND f.state = 'open'

			UNION ALL

			SELECT 'domain' AS match_type, f.id AS fid, f.asset_id
			FROM findings f
			JOIN assets a ON f.asset_id = a.id
			JOIN iocs i ON i.type = 'domain' AND i.active = 1
				AND (a.fqdn = i.value OR a.hostname = i.value)
			WHERE f.tenant_id = ? AND f.state = 'open'
				AND (a.fqdn != '' OR a.hostname != '')
		) sub
		JOIN findings f ON f.id = sub.fid
		JOIN assets a ON a.id = sub.asset_id
		JOIN iocs i ON i.active = 1
			AND (
				(sub.match_type = 'ip' AND i.type = 'ip' AND i.value = a.ip_address)
				OR (sub.match_type = 'cve' AND f.cve_id != '' AND (i.value = f.cve_id OR i.tags LIKE '%' || f.cve_id || '%'))
				OR (sub.match_type = 'domain' AND i.type = 'domain' AND (a.fqdn = i.value OR a.hostname = i.value))
			)`,
		tenantID, tenantID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var matches []model.IOCMatch
	for rows.Next() {
		var m model.IOCMatch
		var active int
		if err := rows.Scan(
			&m.MatchType,
			&m.FindingID, &m.AssetID, &m.AssetIP,
			&m.IOC.ID, &m.IOC.Type, &m.IOC.Value, &m.IOC.Source, &m.IOC.Severity,
			&m.IOC.FirstSeen, &m.IOC.LastSeen, &m.IOC.Tags, &active,
		); err != nil {
			return nil, err
		}
		m.IOC.Active = active != 0
		matches = append(matches, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return matches, nil
}

// TagFindingIOCMatch appends an IOC match tag to a finding's evidence field.
func (db *DB) TagFindingIOCMatch(findingID int64, iocSource string) error {
	tag := "ioc-match:" + iocSource
	_, err := db.conn.Exec(`
		UPDATE findings SET
			evidence = CASE
				WHEN evidence = '' THEN ?
				WHEN evidence LIKE '%' || ? || '%' THEN evidence
				ELSE evidence || ' ' || ?
			END,
			updated_at = CURRENT_TIMESTAMP
		WHERE id = ?`,
		tag, tag, tag, findingID)
	return err
}

// ListSLABreaches returns open findings that have exceeded their tenant's SLA window.
func (db *DB) ListSLABreaches(tenantID int64) ([]model.SLABreach, error) {
	tenant, err := db.GetTenant(tenantID)
	if err != nil {
		return nil, err
	}
	if tenant == nil {
		return nil, nil
	}

	rows, err := db.conn.Query(`
		SELECT id, title, severity, discovered_at
		FROM findings
		WHERE tenant_id = ? AND state = 'open'
		ORDER BY discovered_at ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var breaches []model.SLABreach
	now := time.Now()
	for rows.Next() {
		var id int64
		var title, severity string
		var discoveredAt time.Time
		if err := rows.Scan(&id, &title, &severity, &discoveredAt); err != nil {
			return nil, err
		}

		var slaDays int
		switch severity {
		case "critical":
			slaDays = tenant.CriticalSLADays
		case "high":
			slaDays = tenant.HighSLADays
		case "medium":
			slaDays = tenant.MediumSLADays
		case "low":
			slaDays = tenant.LowSLADays
		default:
			continue // info severity has no SLA
		}

		daysOpen := int(now.Sub(discoveredAt).Hours() / 24)
		if daysOpen > slaDays {
			breaches = append(breaches, model.SLABreach{
				FindingID:    id,
				Title:        title,
				Severity:     severity,
				DiscoveredAt: discoveredAt.Format("2006-01-02"),
				DaysOpen:     daysOpen,
				SLADays:      slaDays,
				OverdueBy:    daysOpen - slaDays,
			})
		}
	}

	return breaches, rows.Err()
}

func mergeTags(existing, newTags string) string {
	if newTags == "" {
		return existing
	}
	if existing == "" {
		return newTags
	}
	seen := make(map[string]bool)
	var parts []string
	for _, t := range strings.Split(existing, ",") {
		t = strings.TrimSpace(t)
		if t != "" && !seen[t] {
			seen[t] = true
			parts = append(parts, t)
		}
	}
	for _, t := range strings.Split(newTags, ",") {
		t = strings.TrimSpace(t)
		if t != "" && !seen[t] {
			seen[t] = true
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, ",")
}
