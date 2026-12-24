package store

import (
	"database/sql"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// InsertAgent inserts a new agent and returns its row ID.
func (db *DB) InsertAgent(a *model.Agent) (int64, error) {
	if a.TenantID == 0 {
		a.TenantID = 1
	}
	now := time.Now()
	res, err := db.conn.Exec(`
		INSERT INTO agents (agent_id, tenant_id, hostname, ip_address,
			os_family, os_version, agent_version, status,
			last_heartbeat, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.AgentID, a.TenantID, a.Hostname, a.IPAddress,
		a.OSFamily, a.OSVersion, a.AgentVersion, a.Status,
		a.LastHeartbeat, now, now,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	a.ID = id
	a.CreatedAt = now
	a.UpdatedAt = now
	return id, nil
}

// UpdateAgentCertFingerprint binds an agent to its issued mTLS client cert by
// fingerprint (set at enrollment). Used to identify agents cryptographically.
func (db *DB) UpdateAgentCertFingerprint(agentID, fingerprint string) error {
	_, err := db.conn.Exec(
		`UPDATE agents SET cert_fingerprint = ?, updated_at = ? WHERE agent_id = ?`,
		fingerprint, time.Now(), agentID,
	)
	return err
}

// GetAgentByAgentID returns an agent by its UUID, or nil if not found.
func (db *DB) GetAgentByAgentID(agentID string) (*model.Agent, error) {
	a := &model.Agent{}
	err := db.conn.QueryRow(`
		SELECT id, agent_id, tenant_id, hostname, ip_address,
			os_family, os_version, agent_version, status,
			last_heartbeat, created_at, updated_at
		FROM agents WHERE agent_id = ?`, agentID,
	).Scan(&a.ID, &a.AgentID, &a.TenantID, &a.Hostname, &a.IPAddress,
		&a.OSFamily, &a.OSVersion, &a.AgentVersion, &a.Status,
		&a.LastHeartbeat, &a.CreatedAt, &a.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

// UpdateAgentHeartbeat updates the agent's status and last heartbeat time.
func (db *DB) UpdateAgentHeartbeat(agentID string, status string) error {
	now := time.Now()
	_, err := db.conn.Exec(`
		UPDATE agents SET status = ?, last_heartbeat = ?, updated_at = ?
		WHERE agent_id = ?`,
		status, now, now, agentID)
	return err
}

// ListAgents returns all agents for a tenant. If tenantID is 0, returns all agents.
func (db *DB) ListAgents(tenantID int64) ([]model.Agent, error) {
	query := `
		SELECT id, agent_id, tenant_id, hostname, ip_address,
			os_family, os_version, agent_version, status,
			last_heartbeat, created_at, updated_at
		FROM agents`
	var args []interface{}
	if tenantID != 0 {
		query += " WHERE tenant_id = ?"
		args = append(args, tenantID)
	}
	query += " ORDER BY hostname"

	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var agents []model.Agent
	for rows.Next() {
		var a model.Agent
		if err := rows.Scan(&a.ID, &a.AgentID, &a.TenantID, &a.Hostname, &a.IPAddress,
			&a.OSFamily, &a.OSVersion, &a.AgentVersion, &a.Status,
			&a.LastHeartbeat, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		agents = append(agents, a)
	}
	return agents, rows.Err()
}

// DeregisterAgent marks an agent as deregistered.
func (db *DB) DeregisterAgent(agentID string) error {
	now := time.Now()
	_, err := db.conn.Exec(`
		UPDATE agents SET status = 'deregistered', updated_at = ?
		WHERE agent_id = ?`, now, agentID)
	return err
}

// migrationV41 stores a SHA-256 hash of each agent's registration token so
// agents can authenticate with their own revocable credential instead of the
// shared admin API key. Agents registered earlier have no hash and keep using
// the API key until they re-enroll.
const migrationV41 = `
ALTER TABLE agents ADD COLUMN token_hash TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_agents_token_hash ON agents(token_hash) WHERE token_hash != '';
`

// SetAgentTokenHash records the hash of an agent's credential token.
func (db *DB) SetAgentTokenHash(agentID, tokenHash string) error {
	_, err := db.conn.Exec(`UPDATE agents SET token_hash = ? WHERE agent_id = ?`, tokenHash, agentID)
	return err
}

// GetAgentByTokenHash returns the agent whose token hashes to tokenHash, or
// nil if none does. An empty hash never matches.
func (db *DB) GetAgentByTokenHash(tokenHash string) (*model.Agent, error) {
	if tokenHash == "" {
		return nil, nil
	}
	var agentID string
	err := db.conn.QueryRow(`SELECT agent_id FROM agents WHERE token_hash = ?`, tokenHash).Scan(&agentID)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return db.GetAgentByAgentID(agentID)
}
