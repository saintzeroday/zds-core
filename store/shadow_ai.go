package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/saintzeroday/zds-core/shadowai"
)

// --- Shadow AI Catalog ---

// SeedShadowAICatalog inserts built-in catalog entries if they don't exist.
func (db *DB) SeedShadowAICatalog(entries []shadowai.CatalogEntry) error {
	for _, e := range entries {
		softwarePatterns, _ := json.Marshal(e.SoftwarePatterns)
		processNames, _ := json.Marshal(e.ProcessNames)
		domains, _ := json.Marshal(e.Domains)
		defaultPorts, _ := json.Marshal(e.DefaultPorts)

		_, err := db.conn.Exec(`
			INSERT OR IGNORE INTO shadow_ai_catalog (
				name, vendor, category, software_patterns, process_names,
				domains, default_ports, data_capable, cloud_based,
				enterprise_avail, built_in
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			e.Name, e.Vendor, e.Category,
			string(softwarePatterns), string(processNames),
			string(domains), string(defaultPorts),
			boolToInt(e.DataCapable), boolToInt(e.CloudBased),
			boolToInt(e.EnterpriseAvail), boolToInt(e.BuiltIn),
		)
		if err != nil {
			return err
		}
	}
	return nil
}

// ListShadowAICatalog returns all catalog entries.
func (db *DB) ListShadowAICatalog() ([]shadowai.CatalogEntry, error) {
	rows, err := db.conn.Query(`
		SELECT id, name, vendor, category, software_patterns, process_names,
			domains, default_ports, data_capable, cloud_based,
			enterprise_avail, built_in
		FROM shadow_ai_catalog ORDER BY category, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCatalogRows(rows)
}

// GetShadowAICatalogEntry returns a catalog entry by ID.
func (db *DB) GetShadowAICatalogEntry(id int64) (*shadowai.CatalogEntry, error) {
	var e shadowai.CatalogEntry
	var softwarePatterns, processNames, domains, defaultPorts string
	var dataCapable, cloudBased, enterpriseAvail, builtIn int

	err := db.conn.QueryRow(`
		SELECT id, name, vendor, category, software_patterns, process_names,
			domains, default_ports, data_capable, cloud_based,
			enterprise_avail, built_in
		FROM shadow_ai_catalog WHERE id = ?`, id).Scan(
		&e.ID, &e.Name, &e.Vendor, &e.Category,
		&softwarePatterns, &processNames, &domains, &defaultPorts,
		&dataCapable, &cloudBased, &enterpriseAvail, &builtIn,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	e.DataCapable = dataCapable != 0
	e.CloudBased = cloudBased != 0
	e.EnterpriseAvail = enterpriseAvail != 0
	e.BuiltIn = builtIn != 0
	_ = json.Unmarshal([]byte(softwarePatterns), &e.SoftwarePatterns)
	_ = json.Unmarshal([]byte(processNames), &e.ProcessNames)
	_ = json.Unmarshal([]byte(domains), &e.Domains)
	_ = json.Unmarshal([]byte(defaultPorts), &e.DefaultPorts)

	return &e, nil
}

// InsertShadowAICatalogEntry inserts a custom catalog entry.
func (db *DB) InsertShadowAICatalogEntry(e *shadowai.CatalogEntry) (int64, error) {
	softwarePatterns, _ := json.Marshal(e.SoftwarePatterns)
	processNames, _ := json.Marshal(e.ProcessNames)
	domains, _ := json.Marshal(e.Domains)
	defaultPorts, _ := json.Marshal(e.DefaultPorts)

	res, err := db.conn.Exec(`
		INSERT INTO shadow_ai_catalog (
			name, vendor, category, software_patterns, process_names,
			domains, default_ports, data_capable, cloud_based,
			enterprise_avail, built_in
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Name, e.Vendor, e.Category,
		string(softwarePatterns), string(processNames),
		string(domains), string(defaultPorts),
		boolToInt(e.DataCapable), boolToInt(e.CloudBased),
		boolToInt(e.EnterpriseAvail), boolToInt(e.BuiltIn),
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func scanCatalogRows(rows *sql.Rows) ([]shadowai.CatalogEntry, error) {
	var entries []shadowai.CatalogEntry
	for rows.Next() {
		var e shadowai.CatalogEntry
		var softwarePatterns, processNames, domains, defaultPorts string
		var dataCapable, cloudBased, enterpriseAvail, builtIn int

		if err := rows.Scan(
			&e.ID, &e.Name, &e.Vendor, &e.Category,
			&softwarePatterns, &processNames, &domains, &defaultPorts,
			&dataCapable, &cloudBased, &enterpriseAvail, &builtIn,
		); err != nil {
			return nil, err
		}

		e.DataCapable = dataCapable != 0
		e.CloudBased = cloudBased != 0
		e.EnterpriseAvail = enterpriseAvail != 0
		e.BuiltIn = builtIn != 0
		_ = json.Unmarshal([]byte(softwarePatterns), &e.SoftwarePatterns)
		_ = json.Unmarshal([]byte(processNames), &e.ProcessNames)
		_ = json.Unmarshal([]byte(domains), &e.Domains)
		_ = json.Unmarshal([]byte(defaultPorts), &e.DefaultPorts)
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// --- Shadow AI Discoveries ---

// UpsertShadowAIDiscovery inserts or updates a discovery (dedup by tenant+asset+catalog+source).
func (db *DB) UpsertShadowAIDiscovery(d *shadowai.Discovery) (int64, bool, error) {
	now := time.Now()
	if d.FirstSeen.IsZero() {
		d.FirstSeen = now
	}
	if d.LastSeen.IsZero() {
		d.LastSeen = now
	}

	// Check for existing
	var existingID int64
	err := db.conn.QueryRow(`
		SELECT id FROM shadow_ai_discoveries
		WHERE tenant_id = ? AND asset_id = ? AND catalog_id = ? AND source = ?`,
		d.TenantID, d.AssetID, d.CatalogID, d.Source).Scan(&existingID)

	if err == nil {
		// Update existing
		_, err := db.conn.Exec(`
			UPDATE shadow_ai_discoveries SET last_seen = ?, evidence = ?, risk_score = ?
			WHERE id = ?`, now, d.Evidence, d.RiskScore, existingID)
		if err != nil {
			return 0, false, err
		}
		return existingID, false, nil
	}
	if err != sql.ErrNoRows {
		return 0, false, err
	}

	// Insert new
	res, err := db.conn.Exec(`
		INSERT INTO shadow_ai_discoveries (
			tenant_id, asset_id, catalog_id, tool_name, category, source,
			evidence, status, risk_score, hostname, ip_address,
			first_seen, last_seen, acknowledged_by
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.TenantID, d.AssetID, d.CatalogID, d.ToolName, d.Category, d.Source,
		d.Evidence, d.Status, d.RiskScore, d.Hostname, d.IPAddress,
		d.FirstSeen, d.LastSeen, d.AcknowledgedBy,
	)
	if err != nil {
		return 0, false, err
	}
	id, err := res.LastInsertId()
	return id, true, err
}

// ListShadowAIDiscoveries returns all discoveries for a tenant.
func (db *DB) ListShadowAIDiscoveries(tenantID int64) ([]shadowai.Discovery, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_id, catalog_id, tool_name, category, source,
			evidence, status, risk_score, hostname, ip_address,
			first_seen, last_seen, acknowledged_by
		FROM shadow_ai_discoveries WHERE tenant_id = ?
		ORDER BY risk_score DESC, last_seen DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDiscoveryRows(rows)
}

// ListShadowAIDiscoveriesByStatus returns discoveries filtered by status.
func (db *DB) ListShadowAIDiscoveriesByStatus(tenantID int64, status string) ([]shadowai.Discovery, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_id, catalog_id, tool_name, category, source,
			evidence, status, risk_score, hostname, ip_address,
			first_seen, last_seen, acknowledged_by
		FROM shadow_ai_discoveries WHERE tenant_id = ? AND status = ?
		ORDER BY risk_score DESC, last_seen DESC`, tenantID, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDiscoveryRows(rows)
}

// ListShadowAIDiscoveriesByAsset returns discoveries for a specific asset.
func (db *DB) ListShadowAIDiscoveriesByAsset(tenantID, assetID int64) ([]shadowai.Discovery, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, asset_id, catalog_id, tool_name, category, source,
			evidence, status, risk_score, hostname, ip_address,
			first_seen, last_seen, acknowledged_by
		FROM shadow_ai_discoveries WHERE tenant_id = ? AND asset_id = ?
		ORDER BY risk_score DESC`, tenantID, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDiscoveryRows(rows)
}

// GetShadowAIDiscovery returns a single discovery by ID, scoped to tenantID;
// returns nil if not found or owned by another tenant.
func (db *DB) GetShadowAIDiscovery(id, tenantID int64) (*shadowai.Discovery, error) {
	var d shadowai.Discovery
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, asset_id, catalog_id, tool_name, category, source,
			evidence, status, risk_score, hostname, ip_address,
			first_seen, last_seen, acknowledged_by
		FROM shadow_ai_discoveries WHERE id = ? AND tenant_id = ?`, id, tenantID).Scan(
		&d.ID, &d.TenantID, &d.AssetID, &d.CatalogID, &d.ToolName, &d.Category, &d.Source,
		&d.Evidence, &d.Status, &d.RiskScore, &d.Hostname, &d.IPAddress,
		&d.FirstSeen, &d.LastSeen, &d.AcknowledgedBy,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// UpdateShadowAIDiscoveryStatus updates the status and optionally the acknowledged_by
// field, scoped to tenantID; a no-op if not found or owned by another tenant.
func (db *DB) UpdateShadowAIDiscoveryStatus(id, tenantID int64, status, acknowledgedBy string) error {
	_, err := db.conn.Exec(`
		UPDATE shadow_ai_discoveries SET status = ?, acknowledged_by = ?
		WHERE id = ? AND tenant_id = ?`, status, acknowledgedBy, id, tenantID)
	return err
}

// ShadowAIStats returns aggregate stats for the dashboard.
func (db *DB) ShadowAIStats(tenantID int64) (*shadowai.Stats, error) {
	var s shadowai.Stats

	err := db.conn.QueryRow(`
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN status = 'unauthorized' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'pending_review' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_score >= 50 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_score >= 75 THEN 1 ELSE 0 END), 0)
		FROM shadow_ai_discoveries WHERE tenant_id = ?`, tenantID).Scan(
		&s.TotalDiscoveries, &s.Unauthorized, &s.Approved, &s.PendingReview,
		&s.HighRisk, &s.CriticalRisk,
	)
	if err != nil {
		return nil, err
	}

	err = db.conn.QueryRow(`
		SELECT COUNT(DISTINCT tool_name) FROM shadow_ai_discoveries WHERE tenant_id = ?`,
		tenantID).Scan(&s.UniqueTools)
	if err != nil {
		return nil, err
	}

	err = db.conn.QueryRow(`
		SELECT COUNT(DISTINCT asset_id) FROM shadow_ai_discoveries WHERE tenant_id = ?`,
		tenantID).Scan(&s.AssetsWithAI)
	if err != nil {
		return nil, err
	}

	return &s, nil
}

func scanDiscoveryRows(rows *sql.Rows) ([]shadowai.Discovery, error) {
	var discoveries []shadowai.Discovery
	for rows.Next() {
		var d shadowai.Discovery
		if err := rows.Scan(
			&d.ID, &d.TenantID, &d.AssetID, &d.CatalogID, &d.ToolName, &d.Category, &d.Source,
			&d.Evidence, &d.Status, &d.RiskScore, &d.Hostname, &d.IPAddress,
			&d.FirstSeen, &d.LastSeen, &d.AcknowledgedBy,
		); err != nil {
			return nil, err
		}
		discoveries = append(discoveries, d)
	}
	return discoveries, rows.Err()
}

// --- Shadow AI Policies ---

// InsertShadowAIPolicy creates a new policy.
func (db *DB) InsertShadowAIPolicy(p *shadowai.Policy) (int64, error) {
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now()
	}
	res, err := db.conn.Exec(`
		INSERT INTO shadow_ai_policies (
			tenant_id, catalog_id, category, tool_name, action,
			risk_override, auto_alert, created_by, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.TenantID, p.CatalogID, p.Category, p.ToolName, p.Action,
		p.RiskOverride, boolToInt(p.AutoAlert), p.CreatedBy, p.CreatedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListShadowAIPolicies returns all policies for a tenant.
func (db *DB) ListShadowAIPolicies(tenantID int64) ([]shadowai.Policy, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, catalog_id, category, tool_name, action,
			risk_override, auto_alert, created_by, created_at
		FROM shadow_ai_policies WHERE tenant_id = ? ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var policies []shadowai.Policy
	for rows.Next() {
		var p shadowai.Policy
		var autoAlert int
		if err := rows.Scan(
			&p.ID, &p.TenantID, &p.CatalogID, &p.Category, &p.ToolName, &p.Action,
			&p.RiskOverride, &autoAlert, &p.CreatedBy, &p.CreatedAt,
		); err != nil {
			return nil, err
		}
		p.AutoAlert = autoAlert != 0
		policies = append(policies, p)
	}
	return policies, rows.Err()
}

// GetShadowAIPolicy returns a policy by ID.
func (db *DB) GetShadowAIPolicy(id int64) (*shadowai.Policy, error) {
	var p shadowai.Policy
	var autoAlert int
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, catalog_id, category, tool_name, action,
			risk_override, auto_alert, created_by, created_at
		FROM shadow_ai_policies WHERE id = ?`, id).Scan(
		&p.ID, &p.TenantID, &p.CatalogID, &p.Category, &p.ToolName, &p.Action,
		&p.RiskOverride, &autoAlert, &p.CreatedBy, &p.CreatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.AutoAlert = autoAlert != 0
	return &p, nil
}

// UpdateShadowAIPolicy updates a policy's action and risk override.
func (db *DB) UpdateShadowAIPolicy(id int64, action string, riskOverride int, autoAlert bool) error {
	_, err := db.conn.Exec(`
		UPDATE shadow_ai_policies SET action = ?, risk_override = ?, auto_alert = ?
		WHERE id = ?`, action, riskOverride, boolToInt(autoAlert), id)
	return err
}

// DeleteShadowAIPolicy deletes a policy.
func (db *DB) DeleteShadowAIPolicy(id, tenantID int64) error {
	_, err := db.conn.Exec(`DELETE FROM shadow_ai_policies WHERE id = ? AND tenant_id = ?`, id, tenantID)
	return err
}
