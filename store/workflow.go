package store

import (
	"database/sql"
	"errors"
	"time"
)

// WorkflowRow represents a workflow as stored in SQLite.
type WorkflowRow struct {
	ID          int64
	TenantID    int64
	Name        string
	Description string
	Enabled     bool
	TriggerType string
	Conditions  string
	StepsJSON   string
	RunCount    int
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// ExecutionRow represents a workflow execution as stored in SQLite.
type ExecutionRow struct {
	ID           int64
	WorkflowID   int64
	TenantID     int64
	Status       string
	TriggerEvent string
	StepsJSON    string
	Error        string
	StartedAt    time.Time
	CompletedAt  *time.Time
}

// InsertWorkflow creates a new workflow and returns its ID.
func (db *DB) InsertWorkflow(tenantID int64, name, description, trigger, conditions, stepsJSON string) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO workflows (tenant_id, name, description, trigger_type, conditions, steps_json)
		VALUES (?, ?, ?, ?, ?, ?)`,
		tenantID, name, description, trigger, conditions, stepsJSON,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetWorkflow returns a workflow by ID, scoped to tenantID. Returns nil if not
// found or owned by another tenant.
func (db *DB) GetWorkflow(id, tenantID int64) (*WorkflowRow, error) {
	r := &WorkflowRow{}
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, name, description, enabled, trigger_type, conditions,
			steps_json, run_count, created_at, updated_at
		FROM workflows WHERE id = ? AND tenant_id = ?`, id, tenantID,
	).Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.Enabled, &r.TriggerType,
		&r.Conditions, &r.StepsJSON, &r.RunCount, &r.CreatedAt, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// ListWorkflows returns all workflows for a tenant.
func (db *DB) ListWorkflows(tenantID int64) ([]WorkflowRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, name, description, enabled, trigger_type, conditions,
			steps_json, run_count, created_at, updated_at
		FROM workflows WHERE tenant_id = ? ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []WorkflowRow
	for rows.Next() {
		var r WorkflowRow
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.Enabled, &r.TriggerType,
			&r.Conditions, &r.StepsJSON, &r.RunCount, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListEnabledWorkflows returns all enabled workflows for a tenant.
func (db *DB) ListEnabledWorkflows(tenantID int64) ([]WorkflowRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, name, description, enabled, trigger_type, conditions,
			steps_json, run_count, created_at, updated_at
		FROM workflows WHERE tenant_id = ? AND enabled = 1 ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []WorkflowRow
	for rows.Next() {
		var r WorkflowRow
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.Enabled, &r.TriggerType,
			&r.Conditions, &r.StepsJSON, &r.RunCount, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpdateWorkflowEnabled sets the enabled flag for a workflow, scoped to tenantID.
func (db *DB) UpdateWorkflowEnabled(id, tenantID int64, enabled bool) error {
	_, err := db.conn.Exec(`UPDATE workflows SET enabled = ?, updated_at = ? WHERE id = ? AND tenant_id = ?`,
		enabled, time.Now(), id, tenantID)
	return err
}

// IncrementWorkflowRunCount bumps the run count for a workflow by 1.
func (db *DB) IncrementWorkflowRunCount(id int64) error {
	_, err := db.conn.Exec(`UPDATE workflows SET run_count = run_count + 1, updated_at = ? WHERE id = ?`,
		time.Now(), id)
	return err
}

// InsertExecution creates a new workflow execution and returns its ID.
func (db *DB) InsertExecution(workflowID, tenantID int64, status, triggerEvent, stepsJSON string) (int64, error) {
	// Set started_at explicitly (Go local time) so it matches completed_at; the
	// column default is SQLite CURRENT_TIMESTAMP (UTC), which would otherwise make
	// started_at and completed_at disagree by the local UTC offset.
	res, err := db.conn.Exec(`
		INSERT INTO workflow_executions (workflow_id, tenant_id, status, trigger_event, steps_json, started_at)
		SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM workflows WHERE id=? AND tenant_id=?)`,
		workflowID, tenantID, status, triggerEvent, stepsJSON, time.Now(), workflowID, tenantID,
	)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, ErrWorkflowConflict
	}
	return res.LastInsertId()
}

// GetExecution returns an execution by ID. Returns nil if not found.
func (db *DB) GetExecution(id int64) (*ExecutionRow, error) {
	r := &ExecutionRow{}
	err := db.conn.QueryRow(`
		SELECT id, workflow_id, tenant_id, status, trigger_event, steps_json, error,
			started_at, completed_at
		FROM workflow_executions WHERE id = ?`, id,
	).Scan(&r.ID, &r.WorkflowID, &r.TenantID, &r.Status, &r.TriggerEvent,
		&r.StepsJSON, &r.Error, &r.StartedAt, &r.CompletedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// UpdateExecution is the legacy unscoped writer. Frozen executions require CAS;
// this method cannot overwrite their configuration or step history.
func (db *DB) UpdateExecution(id int64, status, stepsJSON, errMsg string, completedAt *time.Time) error {
	res, err := db.conn.Exec(`UPDATE workflow_executions
 SET status=?, steps_json=?, error=?, completed_at=? WHERE id=?
 AND NOT EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(steps_json) THEN steps_json ELSE '[]' END)
 WHERE json_type(value, '$.frozen') = 'object')`, status, stepsJSON, errMsg, completedAt, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrWorkflowConflict
	}
	return nil
}

// ListExecutions returns all executions for a tenant, most recent first.
func (db *DB) ListExecutions(tenantID int64) ([]ExecutionRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, workflow_id, tenant_id, status, trigger_event, steps_json, error,
			started_at, completed_at
		FROM workflow_executions WHERE tenant_id = ? ORDER BY started_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ExecutionRow
	for rows.Next() {
		var r ExecutionRow
		if err := rows.Scan(&r.ID, &r.WorkflowID, &r.TenantID, &r.Status, &r.TriggerEvent,
			&r.StepsJSON, &r.Error, &r.StartedAt, &r.CompletedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ErrWorkflowConflict means the tenant/execution or exact expected state no
// longer matches. Callers must reload; they must never dispatch on this error.
var ErrWorkflowConflict = errors.New("workflow state conflict")

// GetExecutionScoped never returns another tenant's frozen configuration.
func (db *DB) GetExecutionScoped(id, tenantID int64) (*ExecutionRow, error) {
	if id <= 0 || tenantID <= 0 {
		return nil, ErrWorkflowConflict
	}
	r := &ExecutionRow{}
	err := db.conn.QueryRow(`SELECT id, workflow_id, tenant_id, status, trigger_event,
 steps_json, error, started_at, completed_at FROM workflow_executions
 WHERE id = ? AND tenant_id = ?`, id, tenantID).Scan(&r.ID, &r.WorkflowID, &r.TenantID,
		&r.Status, &r.TriggerEvent, &r.StepsJSON, &r.Error, &r.StartedAt, &r.CompletedAt)
	if err == sql.ErrNoRows {
		return nil, ErrWorkflowConflict
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// CompareAndSwapExecution is a trusted persistence primitive, not an authorization
// API. The engine validates transitions. The first statement acquires SQLite's
// writer lock and compares the complete frozen/history JSON, preventing stale
// writers across engines, processes and DB handles. Terminal state and run count
// commit together; no external action is performed inside the transaction.
func (db *DB) CompareAndSwapExecution(before, after ExecutionRow) error {
	if before.ID <= 0 || before.TenantID <= 0 || before.WorkflowID <= 0 ||
		before.ID != after.ID || before.TenantID != after.TenantID || before.WorkflowID != after.WorkflowID ||
		(before.Status != "running" && before.Status != "paused") || before.CompletedAt != nil {
		return ErrWorkflowConflict
	}
	terminal := after.Status == "completed" || after.Status == "failed" || after.Status == "cancelled"
	if terminal != (after.CompletedAt != nil) || (!terminal && after.Status != "running" && after.Status != "paused") ||
		before.TriggerEvent != after.TriggerEvent || after.StepsJSON == "" {
		return ErrWorkflowConflict
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE workflow_executions SET status=?, steps_json=?, error=?, completed_at=?
 WHERE id=? AND tenant_id=? AND workflow_id=? AND status=? AND steps_json=? AND error=? AND completed_at IS NULL`,
		after.Status, after.StepsJSON, after.Error, after.CompletedAt, before.ID, before.TenantID, before.WorkflowID, before.Status, before.StepsJSON, before.Error)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrWorkflowConflict
	}
	if terminal {
		res, err = tx.Exec(`UPDATE workflows SET run_count=run_count+1, updated_at=? WHERE id=? AND tenant_id=?`, time.Now(), before.WorkflowID, before.TenantID)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrWorkflowConflict
		}
	}
	return tx.Commit()
}
