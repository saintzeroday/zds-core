package store

import (
	"database/sql"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// InsertVulnerability inserts a new vulnerability and returns its ID.
func (db *DB) InsertVulnerability(v *model.Vulnerability) (int64, error) {
	now := time.Now()
	res, err := db.conn.Exec(`
		INSERT INTO vulnerabilities (cve_id, cwe_ids, title, description, published_at,
			cvss_v3_score, cvss_v3_vector, cvss_v4_score, cvss_v4_vector,
			epss_score, epss_percentile, epss_updated_at,
			in_kev, kev_date_added, kev_due_date,
			exploit_available, exploit_maturity,
			references_json, affected_packages,
			threat_intel_sources,
			source, source_url, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?,
			?, ?, ?, ?,
			?, ?, ?,
			?, ?, ?,
			?, ?,
			?, ?,
			?,
			?, ?, ?, ?)`,
		v.CVEID, v.CWEIDs, v.Title, v.Description, v.PublishedAt,
		v.CVSSv3Score, v.CVSSv3Vector, v.CVSSv4Score, v.CVSSv4Vector,
		v.EPSSScore, v.EPSSPercentile, v.EPSSUpdatedAt,
		boolToInt(v.InKEV), v.KEVDateAdded, v.KEVDueDate,
		boolToInt(v.ExploitAvail), v.ExploitMaturity,
		v.References, v.AffectedPkgs,
		v.ThreatIntelSources,
		v.Source, v.SourceURL, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpsertVulnerability inserts or updates a vulnerability by CVE ID.
func (db *DB) UpsertVulnerability(v *model.Vulnerability) (int64, error) {
	existing, err := db.GetVulnerabilityByCVE(v.CVEID)
	if err != nil {
		return 0, err
	}
	if existing != nil {
		now := time.Now()
		_, err = db.conn.Exec(`
			UPDATE vulnerabilities SET
				cwe_ids = ?, title = ?, description = ?,
				cvss_v3_score = ?, cvss_v3_vector = ?,
				cvss_v4_score = ?, cvss_v4_vector = ?,
				epss_score = ?, epss_percentile = ?, epss_updated_at = ?,
				in_kev = ?, kev_date_added = ?, kev_due_date = ?,
				exploit_available = ?, exploit_maturity = ?,
				references_json = ?, affected_packages = ?,
				threat_intel_sources = ?,
				source = ?, source_url = ?, updated_at = ?
			WHERE id = ?`,
			v.CWEIDs, v.Title, v.Description,
			v.CVSSv3Score, v.CVSSv3Vector,
			v.CVSSv4Score, v.CVSSv4Vector,
			v.EPSSScore, v.EPSSPercentile, v.EPSSUpdatedAt,
			boolToInt(v.InKEV), v.KEVDateAdded, v.KEVDueDate,
			boolToInt(v.ExploitAvail), v.ExploitMaturity,
			v.References, v.AffectedPkgs,
			v.ThreatIntelSources,
			v.Source, v.SourceURL, now,
			existing.ID,
		)
		if err != nil {
			return 0, err
		}
		return existing.ID, nil
	}
	return db.InsertVulnerability(v)
}

const vulnColumns = `id, cve_id, cwe_ids, title, description, published_at,
	cvss_v3_score, cvss_v3_vector, cvss_v4_score, cvss_v4_vector,
	epss_score, epss_percentile, epss_updated_at,
	in_kev, kev_date_added, kev_due_date,
	exploit_available, exploit_maturity,
	references_json, affected_packages,
	source, source_url, created_at, updated_at,
	threat_intel_sources`

// GetVulnerability returns the vulnerability with the given ID.
func (db *DB) GetVulnerability(id int64) (*model.Vulnerability, error) {
	return db.scanVuln(`SELECT `+vulnColumns+` FROM vulnerabilities WHERE id = ?`, id)
}

// GetVulnerabilityByCVE returns the vulnerability matching the given CVE ID.
func (db *DB) GetVulnerabilityByCVE(cveID string) (*model.Vulnerability, error) {
	return db.scanVuln(`SELECT `+vulnColumns+` FROM vulnerabilities WHERE cve_id = ?`, cveID)
}

func (db *DB) scanVuln(query string, arg interface{}) (*model.Vulnerability, error) {
	v := &model.Vulnerability{}
	var inKEV, exploitAvail int
	err := db.conn.QueryRow(query, arg).Scan(
		&v.ID, &v.CVEID, &v.CWEIDs, &v.Title, &v.Description, &v.PublishedAt,
		&v.CVSSv3Score, &v.CVSSv3Vector, &v.CVSSv4Score, &v.CVSSv4Vector,
		&v.EPSSScore, &v.EPSSPercentile, &v.EPSSUpdatedAt,
		&inKEV, &v.KEVDateAdded, &v.KEVDueDate,
		&exploitAvail, &v.ExploitMaturity,
		&v.References, &v.AffectedPkgs,
		&v.Source, &v.SourceURL, &v.CreatedAt, &v.UpdatedAt,
		&v.ThreatIntelSources,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v.InKEV = inKEV != 0
	v.ExploitAvail = exploitAvail != 0
	return v, nil
}

// UpdateKEVFields sets only KEV-related fields on a vulnerability.
// Creates a stub record if the CVE doesn't exist yet.
func (db *DB) UpdateKEVFields(cveID, dateAdded, dueDate string) error {
	now := time.Now()
	existing, err := db.GetVulnerabilityByCVE(cveID)
	if err != nil {
		return err
	}
	if existing != nil {
		_, err = db.conn.Exec(`
			UPDATE vulnerabilities SET
				in_kev = 1, kev_date_added = ?, kev_due_date = ?,
				exploit_available = 1, exploit_maturity = 'weaponized',
				updated_at = ?
			WHERE id = ?`,
			dateAdded, dueDate, now, existing.ID)
		return err
	}
	// Create stub record for CVE not yet in DB.
	var zero time.Time
	_, err = db.conn.Exec(`
		INSERT INTO vulnerabilities (cve_id, published_at, epss_updated_at,
			in_kev, kev_date_added, kev_due_date,
			exploit_available, exploit_maturity, source, created_at, updated_at)
		VALUES (?, ?, ?, 1, ?, ?, 1, 'weaponized', 'kev', ?, ?)`,
		cveID, zero, zero, dateAdded, dueDate, now, now)
	return err
}

// UpdateEPSS updates only EPSS fields on an existing vulnerability.
// Returns false if the CVE is not found (no-op).
func (db *DB) UpdateEPSS(cveID string, score, percentile float64) (bool, error) {
	now := time.Now()
	res, err := db.conn.Exec(`
		UPDATE vulnerabilities SET
			epss_score = ?, epss_percentile = ?, epss_updated_at = ?, updated_at = ?
		WHERE cve_id = ?`,
		score, percentile, now, now, cveID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// MergeVulnrichment updates only non-zero/non-empty fields from the given vulnerability.
// Skips if CVE not found.
func (db *DB) MergeVulnrichment(v *model.Vulnerability) (bool, error) {
	existing, err := db.GetVulnerabilityByCVE(v.CVEID)
	if err != nil {
		return false, err
	}
	if existing == nil {
		return false, nil
	}

	now := time.Now()
	_, err = db.conn.Exec(`
		UPDATE vulnerabilities SET
			cwe_ids = CASE WHEN ? != '' THEN ? ELSE cwe_ids END,
			title = CASE WHEN ? != '' THEN ? ELSE title END,
			description = CASE WHEN ? != '' THEN ? ELSE description END,
			cvss_v3_score = CASE WHEN ? > 0 THEN ? ELSE cvss_v3_score END,
			cvss_v3_vector = CASE WHEN ? != '' THEN ? ELSE cvss_v3_vector END,
			cvss_v4_score = CASE WHEN ? > 0 THEN ? ELSE cvss_v4_score END,
			cvss_v4_vector = CASE WHEN ? != '' THEN ? ELSE cvss_v4_vector END,
			exploit_available = CASE WHEN ? = 1 THEN 1 ELSE exploit_available END,
			exploit_maturity = CASE WHEN ? != '' AND ? != 'none' THEN ? ELSE exploit_maturity END,
			references_json = CASE WHEN ? != '' AND ? != '[]' THEN ? ELSE references_json END,
			affected_packages = CASE WHEN ? != '' AND ? != '[]' THEN ? ELSE affected_packages END,
			source = CASE WHEN source = '' THEN ? ELSE source END,
			updated_at = ?
		WHERE id = ?`,
		v.CWEIDs, v.CWEIDs,
		v.Title, v.Title,
		v.Description, v.Description,
		v.CVSSv3Score, v.CVSSv3Score,
		v.CVSSv3Vector, v.CVSSv3Vector,
		v.CVSSv4Score, v.CVSSv4Score,
		v.CVSSv4Vector, v.CVSSv4Vector,
		boolToInt(v.ExploitAvail),
		v.ExploitMaturity, v.ExploitMaturity, v.ExploitMaturity,
		v.References, v.References, v.References,
		v.AffectedPkgs, v.AffectedPkgs, v.AffectedPkgs,
		v.Source,
		now, existing.ID,
	)
	return err == nil, err
}

// ListVulnerabilitiesByCVEIDs returns vulnerabilities matching the given CVE IDs.
func (db *DB) ListVulnerabilitiesByCVEIDs(cveIDs []string) ([]model.Vulnerability, error) {
	if len(cveIDs) == 0 {
		return nil, nil
	}

	// Explicit columns (not SELECT *) so the Scan order below stays correct if a
	// column is ever added to the table.
	query := "SELECT " + vulnColumns + " FROM vulnerabilities WHERE cve_id IN ("
	args := make([]interface{}, len(cveIDs))
	for i, id := range cveIDs {
		if i > 0 {
			query += ","
		}
		query += "?"
		args[i] = id
	}
	query += ")"

	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var vulns []model.Vulnerability
	for rows.Next() {
		var v model.Vulnerability
		var inKEV, exploitAvail int
		if err := rows.Scan(
			&v.ID, &v.CVEID, &v.CWEIDs, &v.Title, &v.Description, &v.PublishedAt,
			&v.CVSSv3Score, &v.CVSSv3Vector, &v.CVSSv4Score, &v.CVSSv4Vector,
			&v.EPSSScore, &v.EPSSPercentile, &v.EPSSUpdatedAt,
			&inKEV, &v.KEVDateAdded, &v.KEVDueDate,
			&exploitAvail, &v.ExploitMaturity,
			&v.References, &v.AffectedPkgs,
			&v.Source, &v.SourceURL, &v.CreatedAt, &v.UpdatedAt,
			&v.ThreatIntelSources,
		); err != nil {
			return nil, err
		}
		v.InKEV = inKEV != 0
		v.ExploitAvail = exploitAvail != 0
		vulns = append(vulns, v)
	}
	return vulns, rows.Err()
}

// AddThreatIntelSource appends a source tag to the threat_intel_sources field
// if not already present. Returns true if the CVE was found and updated.
func (db *DB) AddThreatIntelSource(cveID, source string) (bool, error) {
	existing, err := db.GetVulnerabilityByCVE(cveID)
	if err != nil {
		return false, err
	}
	if existing == nil {
		return false, nil
	}

	// Check if source already present.
	current := existing.ThreatIntelSources
	for _, s := range strings.Split(current, ",") {
		if strings.TrimSpace(s) == source {
			return true, nil // already tagged
		}
	}

	updated := current
	if updated == "" {
		updated = source
	} else {
		updated = updated + "," + source
	}

	now := time.Now()
	_, err = db.conn.Exec(`
		UPDATE vulnerabilities SET threat_intel_sources = ?, updated_at = ? WHERE id = ?`,
		updated, now, existing.ID)
	if err != nil {
		return false, err
	}
	return true, nil
}

// ListKEVVulnerabilities returns all vulnerabilities in the CISA KEV catalog.
func (db *DB) ListKEVVulnerabilities() ([]model.Vulnerability, error) {
	rows, err := db.conn.Query(`
		SELECT id, cve_id, title, cvss_v3_score, epss_score, kev_due_date
		FROM vulnerabilities WHERE in_kev = 1 ORDER BY epss_score DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var vulns []model.Vulnerability
	for rows.Next() {
		var v model.Vulnerability
		if err := rows.Scan(&v.ID, &v.CVEID, &v.Title, &v.CVSSv3Score, &v.EPSSScore, &v.KEVDueDate); err != nil {
			return nil, err
		}
		v.InKEV = true
		vulns = append(vulns, v)
	}
	return vulns, rows.Err()
}
