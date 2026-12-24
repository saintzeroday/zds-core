package store

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
)

var (
	ErrAgentTaskStatus   = errors.New("invalid terminal agent task status")
	ErrAgentTaskNotFound = errors.New("agent task not found")
	ErrAgentTaskConflict = errors.New("agent task result conflicts with retained evidence")
	ErrAgentTaskSize     = errors.New("agent task exceeds bounded delivery budget")
)

const MaxAgentTaskParamsBytes = 64 << 10

// AgentTask is the DB representation of a task dispatched to an agent.
type AgentTask struct {
	ID          int64
	TaskID      string
	AgentID     string
	Command     string
	Params      string
	Status      string // pending | claimed | completed | failed
	Result      string
	ExitCode    int
	Error       string
	CreatedBy   string
	CreatedAt   time.Time
	ClaimedAt   sql.NullTime
	CompletedAt sql.NullTime
}

// InsertAgentTask queues a task for an agent (dispatched from the console).
func (db *DB) InsertAgentTask(t *AgentTask) error {
	if t == nil || len(t.Params) > MaxAgentTaskParamsBytes || len(t.Command) > 128 || len(t.TaskID) > 128 || len(t.AgentID) > 128 {
		return ErrAgentTaskSize
	}
	_, err := db.conn.Exec(`
		INSERT INTO agent_tasks (task_id, agent_id, command, params, status, created_by)
		VALUES (?, ?, ?, ?, 'pending', ?)`,
		t.TaskID, t.AgentID, t.Command, t.Params, t.CreatedBy)
	return err
}

// UpdateAgentTaskResult records the outcome of a dispatched task reported by the
// agent: terminal status (completed|failed), captured output, exit code, error.
// UpdateAgentTaskResult records a task's outcome, scoped to the reporting agent.
// agentID is the mTLS-cert-verified caller (route {id} == cert CN); binding the
// update to it stops an agent overwriting another agent's task result by task id.
func (db *DB) UpdateAgentTaskResult(taskID, agentID, status, result string, exitCode int, errStr string) error {
	if status == "" {
		status = "completed"
	}
	if status != "completed" && status != "failed" {
		return ErrAgentTaskStatus
	}
	res, err := db.conn.Exec(`
		UPDATE agent_tasks
		SET status = ?, result = ?, exit_code = ?, error = ?, completed_at = ?
		WHERE task_id = ? AND agent_id = ? AND status IN ('pending','claimed')`,
		status, result, exitCode, errStr, time.Now(), taskID, agentID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	var savedStatus, savedResult, savedError string
	var savedCode int
	err = db.conn.QueryRow(`SELECT status,result,exit_code,error FROM agent_tasks WHERE task_id=? AND agent_id=?`, taskID, agentID).Scan(&savedStatus, &savedResult, &savedCode, &savedError)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrAgentTaskNotFound
	}
	if err != nil {
		return err
	}
	if savedStatus == status && savedResult == result && savedCode == exitCode && savedError == errStr {
		return nil
	}
	return ErrAgentTaskConflict
}

// ListAgentTasks returns recent tasks for an agent WITH their results, newest
// first. Read-only — unlike GetPendingAgentTasks it never claims/mutates, so the
// dashboard can show task history without affecting the agent's work queue.
func (db *DB) ListAgentTasks(agentID string, limit int) ([]AgentTask, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := db.conn.Query(`
		SELECT id, task_id, agent_id, command, params, status, result, exit_code, error, created_by, created_at, claimed_at, completed_at
		FROM agent_tasks WHERE agent_id = ?
		ORDER BY created_at DESC LIMIT ?`, agentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tasks []AgentTask
	for rows.Next() {
		var t AgentTask
		if err := rows.Scan(&t.ID, &t.TaskID, &t.AgentID, &t.Command, &t.Params,
			&t.Status, &t.Result, &t.ExitCode, &t.Error, &t.CreatedBy,
			&t.CreatedAt, &t.ClaimedAt, &t.CompletedAt); err != nil {
			return nil, err
		}
		tasks = append(tasks, t)
	}
	return tasks, rows.Err()
}

// GetPendingAgentTasks returns all pending tasks for an agent and marks them as claimed.
func (db *DB) GetPendingAgentTasks(agentID string) ([]AgentTask, error) {
	tx, err := db.conn.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now()
	rows, err := tx.Query(`
		WITH candidates AS (
		 SELECT id,created_at,length(CAST(params AS BLOB))+length(CAST(command AS BLOB))+length(CAST(task_id AS BLOB))+1024 AS bytes
		 FROM agent_tasks WHERE agent_id=? AND status='pending' AND length(CAST(params AS BLOB))<=?
		 ORDER BY created_at ASC,id ASC LIMIT 100
		), budgeted AS (SELECT id,SUM(bytes) OVER(ORDER BY created_at ASC,id ASC) AS total FROM candidates)
		UPDATE agent_tasks SET status='claimed',claimed_at=?
		WHERE id IN (SELECT id FROM budgeted WHERE total<=1048576) AND status='pending'
		RETURNING id,task_id,agent_id,command,params,status,created_at`, agentID, MaxAgentTaskParamsBytes, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tasks []AgentTask
	for rows.Next() {
		var t AgentTask
		if err := rows.Scan(&t.ID, &t.TaskID, &t.AgentID, &t.Command, &t.Params, &t.Status, &t.CreatedAt); err != nil {
			return nil, err
		}
		tasks = append(tasks, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("committing task claims: %w", err)
	}
	sort.Slice(tasks, func(i, j int) bool {
		if tasks[i].CreatedAt.Equal(tasks[j].CreatedAt) {
			return tasks[i].ID < tasks[j].ID
		}
		return tasks[i].CreatedAt.Before(tasks[j].CreatedAt)
	})
	return tasks, nil
}

// CompleteAgentTask marks a task as completed.
func (db *DB) CompleteAgentTask(taskID string) error {
	var agentID, result, errStr string
	var exitCode int
	err := db.conn.QueryRow(`SELECT agent_id,result,exit_code,error FROM agent_tasks WHERE task_id=?`, taskID).Scan(&agentID, &result, &exitCode, &errStr)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrAgentTaskNotFound
	}
	if err != nil {
		return err
	}
	return db.UpdateAgentTaskResult(taskID, agentID, "completed", result, exitCode, errStr)
}

// UpdateAgentSystemInfo updates an agent's OS fields.
func (db *DB) UpdateAgentSystemInfo(agentID, osFamily, osVersion string) error {
	_, err := db.conn.Exec(`
		UPDATE agents SET os_family = ?, os_version = ?, updated_at = ?
		WHERE agent_id = ?`, osFamily, osVersion, time.Now(), agentID)
	return err
}

// StoreAgentResultJSON stores raw JSON results from an agent.
func (db *DB) StoreAgentResultJSON(agentID, scanType string, data []byte) error {
	_, err := db.conn.Exec(`
		INSERT INTO agent_results (agent_id, scan_type, result_json)
		VALUES (?, ?, ?)`, agentID, scanType, string(data))
	return err
}

// GetLatestAgentResult returns the most recent result of a given type for an agent.
func (db *DB) GetLatestAgentResult(agentID, scanType string) (string, error) {
	var result string
	err := db.conn.QueryRow(`
		SELECT result_json FROM agent_results
		WHERE agent_id = ? AND scan_type = ?
		ORDER BY created_at DESC LIMIT 1`, agentID, scanType).Scan(&result)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return result, err
}

// ListRecentAgentTasks returns the most recent dispatched tasks (with results)
// for the console's activity view, scoped to one tenant. agent_tasks has no
// tenant_id of its own, so it joins through agents (which does) — a task belongs
// to the tenant that owns its agent. Without this the console would show every
// customer's commands and outputs.
func (db *DB) ListRecentAgentTasks(tenantID int64, limit int) ([]AgentTask, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := db.conn.Query(`
		SELECT t.id, t.task_id, t.agent_id, t.command, t.params, t.status, t.result, t.exit_code, t.error, t.created_by, t.created_at, t.claimed_at, t.completed_at
		FROM agent_tasks t
		JOIN agents a ON a.agent_id = t.agent_id
		WHERE a.tenant_id = ?
		ORDER BY t.created_at DESC LIMIT ?`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tasks []AgentTask
	for rows.Next() {
		var t AgentTask
		if err := rows.Scan(&t.ID, &t.TaskID, &t.AgentID, &t.Command, &t.Params,
			&t.Status, &t.Result, &t.ExitCode, &t.Error, &t.CreatedBy,
			&t.CreatedAt, &t.ClaimedAt, &t.CompletedAt); err != nil {
			return nil, err
		}
		tasks = append(tasks, t)
	}
	return tasks, rows.Err()
}
