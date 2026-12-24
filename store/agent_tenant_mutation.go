package store

import "time"

// InsertAgentTaskForTenant atomically admits a task only while the agent belongs to tenantID.
func (db *DB) InsertAgentTaskForTenant(t *AgentTask, tenantID int64) (bool, error) {
	result, err := db.conn.Exec(`INSERT INTO agent_tasks (task_id, agent_id, command, params, status, created_by)
		SELECT ?, agent_id, ?, ?, 'pending', ? FROM agents WHERE agent_id = ? AND tenant_id = ?`,
		t.TaskID, t.Command, t.Params, t.CreatedBy, t.AgentID, tenantID)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

// DeregisterAgentForTenant updates only an agent currently owned by tenantID.
func (db *DB) DeregisterAgentForTenant(agentID string, tenantID int64) (bool, error) {
	result, err := db.conn.Exec(`UPDATE agents SET status = 'deregistered', updated_at = ? WHERE agent_id = ? AND tenant_id = ?`, time.Now(), agentID, tenantID)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}
