package store

import (
	"database/sql"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// InsertSchedule creates a new scheduled job. Returns the new row ID.
func (db *DB) InsertSchedule(s *model.Schedule) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO schedules (tenant_id, name, command, cron_expr, enabled)
		VALUES (?, ?, ?, ?, ?)`,
		s.TenantID, s.Name, s.Command, s.CronExpr, boolToInt(s.Enabled),
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetSchedule returns a schedule by ID, scoped to tenantID; returns nil if not
// found or owned by another tenant.
func (db *DB) GetSchedule(id, tenantID int64) (*model.Schedule, error) {
	s := &model.Schedule{}
	var enabled int
	var lastRunAt sql.NullTime
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, name, command, cron_expr, enabled,
			last_run_at, last_status, created_at, updated_at
		FROM schedules WHERE id = ? AND tenant_id = ?`, id, tenantID,
	).Scan(&s.ID, &s.TenantID, &s.Name, &s.Command, &s.CronExpr, &enabled,
		&lastRunAt, &s.LastStatus, &s.CreatedAt, &s.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.Enabled = enabled != 0
	if lastRunAt.Valid {
		s.LastRunAt = lastRunAt.Time
	}
	return s, nil
}

// GetScheduleByName returns a schedule by name, or nil if not found.
func (db *DB) GetScheduleByName(name string) (*model.Schedule, error) {
	s := &model.Schedule{}
	var enabled int
	var lastRunAt sql.NullTime
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, name, command, cron_expr, enabled,
			last_run_at, last_status, created_at, updated_at
		FROM schedules WHERE name = ?`, name,
	).Scan(&s.ID, &s.TenantID, &s.Name, &s.Command, &s.CronExpr, &enabled,
		&lastRunAt, &s.LastStatus, &s.CreatedAt, &s.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.Enabled = enabled != 0
	if lastRunAt.Valid {
		s.LastRunAt = lastRunAt.Time
	}
	return s, nil
}

// ListSchedules returns all scheduled jobs ordered by name.
// If tenantID is provided and non-zero, results are filtered by tenant.
func (db *DB) ListSchedules(tenantID ...int64) ([]model.Schedule, error) {
	query := `
		SELECT id, tenant_id, name, command, cron_expr, enabled,
			last_run_at, last_status, created_at, updated_at
		FROM schedules`
	var args []interface{}
	if len(tenantID) > 0 && tenantID[0] != 0 {
		query += " WHERE tenant_id = ?"
		args = append(args, tenantID[0])
	}
	query += " ORDER BY name"
	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var schedules []model.Schedule
	for rows.Next() {
		var s model.Schedule
		var enabled int
		var lastRunAt sql.NullTime
		if err := rows.Scan(&s.ID, &s.TenantID, &s.Name, &s.Command, &s.CronExpr,
			&enabled, &lastRunAt, &s.LastStatus, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		s.Enabled = enabled != 0
		if lastRunAt.Valid {
			s.LastRunAt = lastRunAt.Time
		}
		schedules = append(schedules, s)
	}
	return schedules, rows.Err()
}

// ListEnabledSchedules returns only enabled scheduled jobs.
// If tenantID is provided and non-zero, results are filtered by tenant.
func (db *DB) ListEnabledSchedules(tenantID ...int64) ([]model.Schedule, error) {
	query := `
		SELECT id, tenant_id, name, command, cron_expr, enabled,
			last_run_at, last_status, created_at, updated_at
		FROM schedules WHERE enabled = 1`
	var args []interface{}
	if len(tenantID) > 0 && tenantID[0] != 0 {
		query += " AND tenant_id = ?"
		args = append(args, tenantID[0])
	}
	query += " ORDER BY name"
	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var schedules []model.Schedule
	for rows.Next() {
		var s model.Schedule
		var enabled int
		var lastRunAt sql.NullTime
		if err := rows.Scan(&s.ID, &s.TenantID, &s.Name, &s.Command, &s.CronExpr,
			&enabled, &lastRunAt, &s.LastStatus, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		s.Enabled = enabled != 0
		if lastRunAt.Valid {
			s.LastRunAt = lastRunAt.Time
		}
		schedules = append(schedules, s)
	}
	return schedules, rows.Err()
}

// EnableSchedule enables a schedule by ID.
func (db *DB) EnableSchedule(id int64) error {
	_, err := db.conn.Exec(`UPDATE schedules SET enabled = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, id)
	return err
}

// DisableSchedule disables a schedule by ID.
func (db *DB) DisableSchedule(id int64) error {
	_, err := db.conn.Exec(`UPDATE schedules SET enabled = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, id)
	return err
}

// DeleteSchedule removes a schedule and its runs by ID, scoped to tenantID; a
// schedule owned by another tenant (and its runs) is left untouched.
func (db *DB) DeleteSchedule(id, tenantID int64) error {
	_, err := db.conn.Exec(`
		DELETE FROM schedule_runs
		WHERE schedule_id = ?
		  AND schedule_id IN (SELECT id FROM schedules WHERE id = ? AND tenant_id = ?)`,
		id, id, tenantID)
	if err != nil {
		return err
	}
	_, err = db.conn.Exec(`DELETE FROM schedules WHERE id = ? AND tenant_id = ?`, id, tenantID)
	return err
}

// UpdateScheduleLastRun records when a schedule was last executed and its status.
func (db *DB) UpdateScheduleLastRun(id int64, runAt time.Time, status string) error {
	_, err := db.conn.Exec(`
		UPDATE schedules SET last_run_at = ?, last_status = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?`, runAt, status, id)
	return err
}

// InsertScheduleRun records the start of a schedule execution. Returns the new row ID.
func (db *DB) InsertScheduleRun(r *model.ScheduleRun) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO schedule_runs (schedule_id, started_at, status)
		VALUES (?, ?, ?)`,
		r.ScheduleID, r.StartedAt, r.Status,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// CompleteScheduleRun updates a run with its final status, output, and error message.
func (db *DB) CompleteScheduleRun(id int64, status, output, errorMsg string) error {
	_, err := db.conn.Exec(`
		UPDATE schedule_runs SET finished_at = ?, status = ?, output = ?, error_msg = ?
		WHERE id = ?`,
		time.Now(), status, output, errorMsg, id)
	return err
}

// ListScheduleRuns returns runs for a given schedule, most recent first.
func (db *DB) ListScheduleRuns(scheduleID int64, limit int) ([]model.ScheduleRun, error) {
	rows, err := db.conn.Query(`
		SELECT id, schedule_id, started_at, finished_at, status, output, error_msg
		FROM schedule_runs WHERE schedule_id = ?
		ORDER BY started_at DESC LIMIT ?`, scheduleID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var runs []model.ScheduleRun
	for rows.Next() {
		var r model.ScheduleRun
		var finishedAt sql.NullTime
		if err := rows.Scan(&r.ID, &r.ScheduleID, &r.StartedAt, &finishedAt,
			&r.Status, &r.Output, &r.ErrorMsg); err != nil {
			return nil, err
		}
		if finishedAt.Valid {
			r.FinishedAt = finishedAt.Time
		}
		runs = append(runs, r)
	}
	return runs, rows.Err()
}
