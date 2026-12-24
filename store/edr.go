package store

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// InsertEDRSync records a sync event.
func (db *DB) InsertEDRSync(s *model.EDRSync) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO edr_syncs (tenant_id, sync_type, status, items_synced, error_msg, started_at, completed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		s.TenantID, s.SyncType, s.Status, s.ItemsSynced, s.ErrorMsg, s.StartedAt, s.CompletedAt,
	)
	if err != nil {
		return 0, fmt.Errorf("inserting edr sync: %w", err)
	}
	return res.LastInsertId()
}

// GetLastEDRSync returns the most recent sync for a given sync type.
func (db *DB) GetLastEDRSync(syncType string, tenantID int64) (*model.EDRSync, error) {
	s := &model.EDRSync{}
	var completedAt sql.NullTime
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, sync_type, status, items_synced, error_msg, started_at, completed_at
		FROM edr_syncs
		WHERE sync_type = ? AND tenant_id = ?
		ORDER BY started_at DESC
		LIMIT 1`, syncType, tenantID,
	).Scan(&s.ID, &s.TenantID, &s.SyncType, &s.Status, &s.ItemsSynced, &s.ErrorMsg, &s.StartedAt, &completedAt)
	if err != nil {
		return nil, fmt.Errorf("getting last edr sync: %w", err)
	}
	if completedAt.Valid {
		s.CompletedAt = completedAt.Time
	}
	return s, nil
}

// ListEDRSyncs returns recent sync operations for a tenant.
func (db *DB) ListEDRSyncs(tenantID int64, limit int) ([]model.EDRSync, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, sync_type, status, items_synced, error_msg, started_at, completed_at
		FROM edr_syncs
		WHERE tenant_id = ?
		ORDER BY started_at DESC
		LIMIT ?`, tenantID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("listing edr syncs: %w", err)
	}
	defer rows.Close()

	var syncs []model.EDRSync
	for rows.Next() {
		var s model.EDRSync
		var completedAt sql.NullTime
		if err := rows.Scan(&s.ID, &s.TenantID, &s.SyncType, &s.Status, &s.ItemsSynced, &s.ErrorMsg, &s.StartedAt, &completedAt); err != nil {
			return nil, fmt.Errorf("scanning edr sync row: %w", err)
		}
		if completedAt.Valid {
			s.CompletedAt = completedAt.Time
		}
		syncs = append(syncs, s)
	}
	return syncs, rows.Err()
}

// GetEDRAgentMapping returns the ZDS asset ID for a Wazuh agent ID.
func (db *DB) GetEDRAgentMapping(wazuhAgentID string, tenantID int64) (int64, error) {
	var assetID int64
	err := db.conn.QueryRow(`
		SELECT asset_id FROM edr_agent_mappings
		WHERE wazuh_agent_id = ? AND tenant_id = ?`, wazuhAgentID, tenantID,
	).Scan(&assetID)
	if err != nil {
		return 0, fmt.Errorf("getting edr agent mapping: %w", err)
	}
	return assetID, nil
}

// SetEDRAgentMapping creates or updates a Wazuh agent to ZDS asset mapping.
func (db *DB) SetEDRAgentMapping(wazuhAgentID string, assetID int64, tenantID int64) error {
	_, err := db.conn.Exec(`
		INSERT INTO edr_agent_mappings (tenant_id, wazuh_agent_id, asset_id, last_synced_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(tenant_id, wazuh_agent_id)
		DO UPDATE SET asset_id = excluded.asset_id, last_synced_at = excluded.last_synced_at`,
		tenantID, wazuhAgentID, assetID, time.Now(),
	)
	if err != nil {
		return fmt.Errorf("setting edr agent mapping: %w", err)
	}
	return nil
}

// ListEDRAgentMappings returns all mappings for a tenant.
func (db *DB) ListEDRAgentMappings(tenantID int64) ([]model.EDRAgentMapping, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, wazuh_agent_id, asset_id, last_synced_at
		FROM edr_agent_mappings
		WHERE tenant_id = ?
		ORDER BY wazuh_agent_id`, tenantID,
	)
	if err != nil {
		return nil, fmt.Errorf("listing edr agent mappings: %w", err)
	}
	defer rows.Close()

	var mappings []model.EDRAgentMapping
	for rows.Next() {
		var m model.EDRAgentMapping
		if err := rows.Scan(&m.ID, &m.TenantID, &m.WazuhAgentID, &m.AssetID, &m.LastSyncedAt); err != nil {
			return nil, fmt.Errorf("scanning edr agent mapping row: %w", err)
		}
		mappings = append(mappings, m)
	}
	return mappings, rows.Err()
}

// EDRAgentCounts holds aggregate counts for the EDR overview page.
type EDRAgentCounts struct {
	Active         int
	Disconnected   int
	NeverConnected int
	Total          int
}

// CountEDRAgents returns agent status counts for the EDR overview.
func (db *DB) CountEDRAgents(tenantID int64) (*EDRAgentCounts, error) {
	c := &EDRAgentCounts{}

	query := `SELECT
		COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status = 'inactive' OR status = 'deregistered' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0),
		COUNT(*)
	FROM agents`
	var args []interface{}
	if tenantID != 0 {
		query += " WHERE tenant_id = ?"
		args = append(args, tenantID)
	}

	err := db.conn.QueryRow(query, args...).Scan(
		&c.Active, &c.Disconnected, &c.NeverConnected, &c.Total,
	)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// ListEDRFindings returns findings filtered by scanner and category for EDR pages.
func (db *DB) ListEDRFindings(tenantID int64, scanner, category, severity string, limit int) ([]FindingRow, error) {
	query := `
		SELECT f.id, f.tenant_id, f.asset_id, f.scanner, f.scanner_finding_id, f.category,
			f.title, f.severity, f.evidence, f.raw_output,
			f.vulnerability_id, f.cve_id, f.cwe_id,
			f.cvss_base_score, f.cvss_base_vector, f.cvss_v4_score, f.cvss_v4_vector,
			f.epss_score, f.epss_percentile, f.in_kev, f.kev_due_date,
			f.exploit_available, f.exploit_maturity,
			f.port, f.protocol, f.service,
			f.fingerprint_hash, f.is_duplicate, f.duplicate_of_id,
			f.state, f.remediation_due_date, f.assigned_to,
			f.discovered_at, f.updated_at,
			a.ip_address, a.hostname, a.context
		FROM findings f
		JOIN assets a ON f.asset_id = a.id
		WHERE f.tenant_id = ?`
	args := []interface{}{tenantID}

	if scanner != "" {
		query += " AND f.scanner = ?"
		args = append(args, scanner)
	}
	if category != "" {
		query += " AND f.category = ?"
		args = append(args, category)
	}
	if severity != "" {
		query += " AND f.severity = ?"
		args = append(args, severity)
	}

	query += " ORDER BY f.discovered_at DESC"
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}

	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []FindingRow
	for rows.Next() {
		var r FindingRow
		var inKEV, exploitAvail, isDuplicate int
		if err := rows.Scan(
			&r.Finding.ID, &r.Finding.TenantID, &r.Finding.AssetID,
			&r.Finding.Scanner, &r.Finding.ScannerFindingID, &r.Finding.Category,
			&r.Finding.Title, &r.Finding.Severity, &r.Finding.Evidence, &r.Finding.RawOutput,
			&r.Finding.VulnerabilityID, &r.Finding.CVEID, &r.Finding.CWEID,
			&r.Finding.CVSSBaseScore, &r.Finding.CVSSBaseVector,
			&r.Finding.CVSSv4Score, &r.Finding.CVSSv4Vector,
			&r.Finding.EPSSScore, &r.Finding.EPSSPercentile, &inKEV, &r.Finding.KEVDueDate,
			&exploitAvail, &r.Finding.ExploitMaturity,
			&r.Finding.Port, &r.Finding.Protocol, &r.Finding.Service,
			&r.Finding.FingerprintHash, &isDuplicate, &r.Finding.DuplicateOfID,
			&r.Finding.State, &r.Finding.RemediationDueDate, &r.Finding.AssignedTo,
			&r.Finding.DiscoveredAt, &r.Finding.UpdatedAt,
			&r.AssetIP, &r.AssetHostname, &r.AssetContext,
		); err != nil {
			return nil, err
		}
		r.Finding.InKEV = inKEV != 0
		r.Finding.ExploitAvail = exploitAvail != 0
		r.Finding.IsDuplicate = isDuplicate != 0
		list = append(list, r)
	}
	return list, rows.Err()
}
