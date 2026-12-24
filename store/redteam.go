package store

import (
	"database/sql"
	"encoding/json"
	"time"
)

// RTEngagement is a stored pentest or red team engagement.
type RTEngagement struct {
	ID                int64     `json:"id"`
	TenantID          int64     `json:"tenant_id"`
	Name              string    `json:"name"`
	Type              string    `json:"type"`
	Scope             string    `json:"scope"`
	RulesOfEngagement string    `json:"rules_of_engagement"`
	StartDate         string    `json:"start_date"`
	EndDate           string    `json:"end_date"`
	Status            string    `json:"status"`
	LeadTester        string    `json:"lead_tester"`
	Methodology       string    `json:"methodology"`
	FindingsCount     int       `json:"findings_count"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// RTFinding is a stored pentest finding.
type RTFinding struct {
	ID               int64     `json:"id"`
	TenantID         int64     `json:"tenant_id"`
	EngagementID     int64     `json:"engagement_id"`
	Title            string    `json:"title"`
	Description      string    `json:"description"`
	Severity         string    `json:"severity"`
	CVSSScore        float64   `json:"cvss_score"`
	CVSSVector       string    `json:"cvss_vector"`
	CVEID            string    `json:"cve_id"`
	CWEID            string    `json:"cwe_id"`
	AffectedAssets   []string  `json:"affected_assets"`
	StepsToReproduce string    `json:"steps_to_reproduce"`
	Evidence         string    `json:"evidence"`
	Remediation      string    `json:"remediation"`
	MitreIDs         []string  `json:"mitre_ids"`
	Status           string    `json:"status"`
	DiscoveredAt     time.Time `json:"discovered_at"`
}

// RTBASResult is a stored breach-and-attack-simulation result.
type RTBASResult struct {
	ID            int64     `json:"id"`
	TenantID      int64     `json:"tenant_id"`
	EngagementID  int64     `json:"engagement_id"`
	Tool          string    `json:"tool"`
	TechniqueID   string    `json:"technique_id"`
	TechniqueName string    `json:"technique_name"`
	TestName      string    `json:"test_name"`
	Result        string    `json:"result"`
	DetectionTime float64   `json:"detection_time"`
	Details       string    `json:"details"`
	ExecutedAt    time.Time `json:"executed_at"`
}

// RTCoverage is a stored ATT&CK technique coverage record.
type RTCoverage struct {
	ID            int64      `json:"id"`
	TenantID      int64      `json:"tenant_id"`
	TechniqueID   string     `json:"technique_id"`
	TechniqueName string     `json:"technique_name"`
	Tactic        string     `json:"tactic"`
	Tested        bool       `json:"tested"`
	Detected      bool       `json:"detected"`
	Blocked       bool       `json:"blocked"`
	Source        string     `json:"source"`
	LastTested    *time.Time `json:"last_tested"`
}

// CreateRTEngagement inserts a new engagement.
func (db *DB) CreateRTEngagement(e *RTEngagement) (int64, error) {
	res, err := db.conn.Exec(`INSERT INTO rt_engagements
		(tenant_id, name, type, scope, rules_of_engagement, start_date, end_date, status, lead_tester, methodology)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.TenantID, e.Name, e.Type, e.Scope, e.RulesOfEngagement,
		e.StartDate, e.EndDate, e.Status, e.LeadTester, e.Methodology)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListRTEngagements returns all engagements for a tenant.
func (db *DB) ListRTEngagements(tenantID int64) ([]RTEngagement, error) {
	rows, err := db.conn.Query(`SELECT id, tenant_id, name, type, scope, rules_of_engagement,
		start_date, end_date, status, lead_tester, methodology, findings_count, created_at, updated_at
		FROM rt_engagements WHERE tenant_id = ? ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []RTEngagement
	for rows.Next() {
		var e RTEngagement
		if err := rows.Scan(&e.ID, &e.TenantID, &e.Name, &e.Type, &e.Scope, &e.RulesOfEngagement,
			&e.StartDate, &e.EndDate, &e.Status, &e.LeadTester, &e.Methodology,
			&e.FindingsCount, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return result, err
		}
		result = append(result, e)
	}
	return result, rows.Err()
}

// CreateRTFinding inserts a pentest finding.
func (db *DB) CreateRTFinding(f *RTFinding) (int64, error) {
	assetsJSON, _ := json.Marshal(f.AffectedAssets)
	mitreJSON, _ := json.Marshal(f.MitreIDs)

	res, err := db.conn.Exec(`INSERT INTO rt_findings
		(tenant_id, engagement_id, title, description, severity, cvss_score, cvss_vector,
		 cve_id, cwe_id, affected_assets, steps_to_reproduce, evidence, remediation, mitre_ids, status, discovered_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.TenantID, f.EngagementID, f.Title, f.Description, f.Severity, f.CVSSScore, f.CVSSVector,
		f.CVEID, f.CWEID, string(assetsJSON), f.StepsToReproduce, f.Evidence, f.Remediation,
		string(mitreJSON), f.Status, f.DiscoveredAt)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}

	// update engagement findings count
	_, _ = db.conn.Exec(`UPDATE rt_engagements SET findings_count = (
		SELECT COUNT(*) FROM rt_findings WHERE engagement_id = ?
	), updated_at = CURRENT_TIMESTAMP WHERE id = ?`, f.EngagementID, f.EngagementID)

	return id, nil
}

// ListRTFindings returns findings for a tenant, optionally filtered by engagement.
func (db *DB) ListRTFindings(tenantID int64, engagementID ...int64) ([]RTFinding, error) {
	query := `SELECT id, tenant_id, engagement_id, title, description, severity, cvss_score, cvss_vector,
		cve_id, cwe_id, affected_assets, steps_to_reproduce, evidence, remediation, mitre_ids, status, discovered_at
		FROM rt_findings WHERE tenant_id = ?`
	args := []interface{}{tenantID}

	if len(engagementID) > 0 && engagementID[0] > 0 {
		query += ` AND engagement_id = ?`
		args = append(args, engagementID[0])
	}
	query += ` ORDER BY discovered_at DESC`

	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []RTFinding
	for rows.Next() {
		var f RTFinding
		var assetsJSON, mitreJSON string
		if err := rows.Scan(&f.ID, &f.TenantID, &f.EngagementID, &f.Title, &f.Description,
			&f.Severity, &f.CVSSScore, &f.CVSSVector, &f.CVEID, &f.CWEID,
			&assetsJSON, &f.StepsToReproduce, &f.Evidence, &f.Remediation,
			&mitreJSON, &f.Status, &f.DiscoveredAt); err != nil {
			return result, err
		}
		_ = json.Unmarshal([]byte(assetsJSON), &f.AffectedAssets)
		_ = json.Unmarshal([]byte(mitreJSON), &f.MitreIDs)
		result = append(result, f)
	}
	return result, rows.Err()
}

// CreateRTBASResult inserts a BAS result.
func (db *DB) CreateRTBASResult(r *RTBASResult) (int64, error) {
	res, err := db.conn.Exec(`INSERT INTO rt_bas_results
		(tenant_id, engagement_id, tool, technique_id, technique_name, test_name, result, detection_time, details, executed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.TenantID, r.EngagementID, r.Tool, r.TechniqueID, r.TechniqueName,
		r.TestName, r.Result, r.DetectionTime, r.Details, r.ExecutedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListRTBASResults returns BAS results for a tenant.
func (db *DB) ListRTBASResults(tenantID int64) ([]RTBASResult, error) {
	rows, err := db.conn.Query(`SELECT id, tenant_id, engagement_id, tool, technique_id, technique_name,
		test_name, result, detection_time, details, executed_at
		FROM rt_bas_results WHERE tenant_id = ? ORDER BY executed_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []RTBASResult
	for rows.Next() {
		var r RTBASResult
		if err := rows.Scan(&r.ID, &r.TenantID, &r.EngagementID, &r.Tool, &r.TechniqueID,
			&r.TechniqueName, &r.TestName, &r.Result, &r.DetectionTime, &r.Details, &r.ExecutedAt); err != nil {
			return result, err
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

// UpsertRTCoverage upserts an ATT&CK coverage record.
func (db *DB) UpsertRTCoverage(c *RTCoverage) error {
	_, err := db.conn.Exec(`INSERT INTO rt_attack_coverage
		(tenant_id, technique_id, technique_name, tactic, tested, detected, blocked, source, last_tested)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(tenant_id, technique_id) DO UPDATE SET
		technique_name = excluded.technique_name,
		tactic = excluded.tactic,
		tested = excluded.tested,
		detected = excluded.detected,
		blocked = excluded.blocked,
		source = excluded.source,
		last_tested = excluded.last_tested`,
		c.TenantID, c.TechniqueID, c.TechniqueName, c.Tactic,
		c.Tested, c.Detected, c.Blocked, c.Source, c.LastTested)
	return err
}

// ListRTCoverage returns all ATT&CK coverage records for a tenant.
func (db *DB) ListRTCoverage(tenantID int64) ([]RTCoverage, error) {
	rows, err := db.conn.Query(`SELECT id, tenant_id, technique_id, technique_name, tactic,
		tested, detected, blocked, source, last_tested
		FROM rt_attack_coverage WHERE tenant_id = ? ORDER BY tactic, technique_id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []RTCoverage
	for rows.Next() {
		var c RTCoverage
		var lastTested sql.NullTime
		if err := rows.Scan(&c.ID, &c.TenantID, &c.TechniqueID, &c.TechniqueName, &c.Tactic,
			&c.Tested, &c.Detected, &c.Blocked, &c.Source, &lastTested); err != nil {
			return result, err
		}
		if lastTested.Valid {
			c.LastTested = &lastTested.Time
		}
		result = append(result, c)
	}
	return result, rows.Err()
}

// RTFindingStats returns counts by severity for a tenant's pentest findings.
type RTFindingStats struct {
	Total    int
	Critical int
	High     int
	Medium   int
	Low      int
	Info     int
	Open     int
	Fixed    int
}

// GetRTFindingStats returns pentest finding statistics.
func (db *DB) GetRTFindingStats(tenantID int64) (*RTFindingStats, error) {
	s := &RTFindingStats{}
	rows, err := db.conn.Query(`SELECT severity, status, COUNT(*) FROM rt_findings WHERE tenant_id = ? GROUP BY severity, status`, tenantID)
	if err != nil {
		return s, err
	}
	defer rows.Close()

	for rows.Next() {
		var sev, status string
		var count int
		if err := rows.Scan(&sev, &status, &count); err != nil {
			return s, err
		}
		s.Total += count
		switch sev {
		case "critical":
			s.Critical += count
		case "high":
			s.High += count
		case "medium":
			s.Medium += count
		case "low":
			s.Low += count
		case "info":
			s.Info += count
		}
		switch status {
		case "open":
			s.Open += count
		case "remediated", "fixed":
			s.Fixed += count
		}
	}
	return s, rows.Err()
}
