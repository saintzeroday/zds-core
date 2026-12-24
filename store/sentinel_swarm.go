package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/sentinel"
)

var (
	ErrSentinelCampaignNotFound = errors.New("sentinel campaign not found")
	ErrSentinelCampaignConflict = errors.New("sentinel campaign already decided")
)

// SentinelCampaignRecord is a durable correlated campaign row with operator decision metadata.
type SentinelCampaignRecord struct {
	sentinel.CorrelatedCampaign
	DecidedBy    string `json:"decided_by,omitempty"`
	DecidedAt    string `json:"decided_at,omitempty"`
	DecisionNote string `json:"decision_note,omitempty"`
}

// SaveSentinelBulletin persists a SwarmThreatBulletin durably in SQLite.
func (db *DB) SaveSentinelBulletin(b sentinel.SwarmThreatBulletin) error {
	indJSON, err := json.Marshal(b.Indicators)
	if err != nil {
		return fmt.Errorf("marshal bulletin indicators: %w", err)
	}
	mitre := b.MITRETechniques
	if mitre == nil {
		mitre = []string{}
	}
	mitreJSON, err := json.Marshal(mitre)
	if err != nil {
		return fmt.Errorf("marshal bulletin mitre: %w", err)
	}
	_, err = db.conn.Exec(
		`INSERT OR REPLACE INTO sentinel_bulletins
		 (bulletin_id, tenant_id, epoch, origin_agent_id, origin_hostname, severity, verdict,
		  indicators_json, mitre_json, summary, evidence_sha256, issued_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		b.BulletinID, b.TenantID, b.Epoch, b.OriginAgentID, b.OriginHostname,
		b.Severity, b.Verdict, string(indJSON), string(mitreJSON),
		b.Summary, b.EvidenceSHA256, b.IssuedAt,
	)
	if err != nil {
		return fmt.Errorf("save sentinel bulletin: %w", err)
	}
	return nil
}

// ListSentinelBulletins returns recent threat bulletins strictly scoped to tenantID.
func (db *DB) ListSentinelBulletins(tenantID int64, limit int) ([]sentinel.SwarmThreatBulletin, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := db.conn.Query(
		`SELECT bulletin_id, tenant_id, epoch, origin_agent_id, origin_hostname, severity, verdict,
		        indicators_json, mitre_json, summary, evidence_sha256, issued_at
		 FROM sentinel_bulletins
		 WHERE tenant_id = ?
		 ORDER BY issued_at DESC, epoch DESC
		 LIMIT ?`,
		tenantID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list sentinel bulletins: %w", err)
	}
	defer rows.Close()

	var out []sentinel.SwarmThreatBulletin
	for rows.Next() {
		var b sentinel.SwarmThreatBulletin
		var indRaw, mitreRaw string
		if err := rows.Scan(
			&b.BulletinID, &b.TenantID, &b.Epoch, &b.OriginAgentID, &b.OriginHostname,
			&b.Severity, &b.Verdict, &indRaw, &mitreRaw, &b.Summary, &b.EvidenceSHA256, &b.IssuedAt,
		); err != nil {
			return nil, fmt.Errorf("scan sentinel bulletin: %w", err)
		}
		_ = json.Unmarshal([]byte(indRaw), &b.Indicators)
		_ = json.Unmarshal([]byte(mitreRaw), &b.MITRETechniques)
		out = append(out, b)
	}
	return out, rows.Err()
}

// UpsertSentinelCampaign persists or updates an active correlated swarm campaign while
// preserving any prior operator approval or dismissal decision.
func (db *DB) UpsertSentinelCampaign(c sentinel.CorrelatedCampaign) error {
	agentsJSON, err := json.Marshal(c.AffectedAgents)
	if err != nil {
		return fmt.Errorf("marshal campaign agents: %w", err)
	}
	actionsJSON, err := json.Marshal(c.ProposedFleetActions)
	if err != nil {
		return fmt.Errorf("marshal campaign actions: %w", err)
	}
	_, err = db.conn.Exec(
		`INSERT INTO sentinel_campaigns
		 (campaign_id, tenant_id, indicator, affected_agents_json, severity, status,
		  authorization, proposed_actions_json, first_seen_at, last_seen_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(campaign_id) DO UPDATE SET
		  affected_agents_json = excluded.affected_agents_json,
		  severity = excluded.severity,
		  proposed_actions_json = excluded.proposed_actions_json,
		  last_seen_at = excluded.last_seen_at`,
		c.CampaignID, c.TenantID, c.Indicator, string(agentsJSON), c.Severity,
		c.Status, sentinel.AuthorizationNoGrant, string(actionsJSON), c.FirstSeenAt, c.LastSeenAt,
	)
	if err != nil {
		return fmt.Errorf("upsert sentinel campaign: %w", err)
	}
	return nil
}

// GetSentinelCampaign loads one campaign strictly scoped to tenantID.
func (db *DB) GetSentinelCampaign(tenantID int64, campaignID string) (*SentinelCampaignRecord, error) {
	var rec SentinelCampaignRecord
	var agentsRaw, actionsRaw string
	err := db.conn.QueryRow(
		`SELECT campaign_id, tenant_id, indicator, affected_agents_json, severity, status,
		        authorization, proposed_actions_json, first_seen_at, last_seen_at,
		        decided_by, decided_at, decision_note
		 FROM sentinel_campaigns
		 WHERE tenant_id = ? AND campaign_id = ?`,
		tenantID, campaignID,
	).Scan(
		&rec.CampaignID, &rec.TenantID, &rec.Indicator, &agentsRaw, &rec.Severity, &rec.Status,
		&rec.Authorization, &actionsRaw, &rec.FirstSeenAt, &rec.LastSeenAt,
		&rec.DecidedBy, &rec.DecidedAt, &rec.DecisionNote,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSentinelCampaignNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get sentinel campaign: %w", err)
	}
	_ = json.Unmarshal([]byte(agentsRaw), &rec.AffectedAgents)
	_ = json.Unmarshal([]byte(actionsRaw), &rec.ProposedFleetActions)
	return &rec, nil
}

// ListSentinelCampaigns returns all durable swarm campaigns strictly scoped to tenantID.
func (db *DB) ListSentinelCampaigns(tenantID int64, limit int) ([]SentinelCampaignRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := db.conn.Query(
		`SELECT campaign_id, tenant_id, indicator, affected_agents_json, severity, status,
		        authorization, proposed_actions_json, first_seen_at, last_seen_at,
		        decided_by, decided_at, decision_note
		 FROM sentinel_campaigns
		 WHERE tenant_id = ?
		 ORDER BY last_seen_at DESC
		 LIMIT ?`,
		tenantID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list sentinel campaigns: %w", err)
	}
	defer rows.Close()

	var out []SentinelCampaignRecord
	for rows.Next() {
		var rec SentinelCampaignRecord
		var agentsRaw, actionsRaw string
		if err := rows.Scan(
			&rec.CampaignID, &rec.TenantID, &rec.Indicator, &agentsRaw, &rec.Severity, &rec.Status,
			&rec.Authorization, &actionsRaw, &rec.FirstSeenAt, &rec.LastSeenAt,
			&rec.DecidedBy, &rec.DecidedAt, &rec.DecisionNote,
		); err != nil {
			return nil, fmt.Errorf("scan sentinel campaign: %w", err)
		}
		_ = json.Unmarshal([]byte(agentsRaw), &rec.AffectedAgents)
		_ = json.Unmarshal([]byte(actionsRaw), &rec.ProposedFleetActions)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// DecideSentinelCampaign atomically approves or dismisses an active correlated campaign
// strictly within tenantID, rejecting double decisions with ErrSentinelCampaignConflict.
func (db *DB) DecideSentinelCampaign(tenantID int64, campaignID, newStatus, operator, note string) (*SentinelCampaignRecord, error) {
	if newStatus != "approved_for_containment" && newStatus != "dismissed" {
		return nil, fmt.Errorf("invalid campaign decision status %q", newStatus)
	}
	if strings.TrimSpace(operator) == "" {
		operator = "operator"
	}
	now := time.Now().UTC().Format(time.RFC3339)

	tx, err := db.conn.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin campaign decision: %w", err)
	}
	defer tx.Rollback()

	var currentStatus string
	err = tx.QueryRow(
		`SELECT status FROM sentinel_campaigns WHERE tenant_id = ? AND campaign_id = ?`,
		tenantID, campaignID,
	).Scan(&currentStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSentinelCampaignNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lookup campaign: %w", err)
	}
	if currentStatus != "active_swarm_attack" {
		return nil, ErrSentinelCampaignConflict
	}

	if _, err := tx.Exec(
		`UPDATE sentinel_campaigns
		 SET status = ?, decided_by = ?, decided_at = ?, decision_note = ?
		 WHERE tenant_id = ? AND campaign_id = ?`,
		newStatus, operator, now, strings.TrimSpace(note), tenantID, campaignID,
	); err != nil {
		return nil, fmt.Errorf("update campaign decision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit campaign decision: %w", err)
	}
	return db.GetSentinelCampaign(tenantID, campaignID)
}

// ListSentinelContainmentReceipts returns recent validated endpoint containment receipts
// strictly scoped to tenantID.
func (db *DB) ListSentinelContainmentReceipts(tenantID int64, limit int) ([]sentinel.ContainmentReceipt, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := db.conn.Query(
		`SELECT r.result_json
		 FROM agent_results r
		 JOIN agents a ON a.agent_id = r.agent_id
		 WHERE a.tenant_id = ? AND r.scan_type = 'sentinel_containment_receipt'
		 ORDER BY r.id DESC
		 LIMIT ?`,
		tenantID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list sentinel containment receipts: %w", err)
	}
	defer rows.Close()

	var out []sentinel.ContainmentReceipt
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec sentinel.ContainmentReceipt
		if err := json.Unmarshal([]byte(raw), &rec); err == nil && rec.OrderID != "" {
			out = append(out, rec)
		}
	}
	return out, rows.Err()
}
