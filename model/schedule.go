package model

import "time"

// Schedule represents a scheduled job definition.
type Schedule struct {
	ID         int64     `json:"id"`
	TenantID   int64     `json:"tenant_id"`
	Name       string    `json:"name"`
	Command    string    `json:"command"`
	CronExpr   string    `json:"cron_expr"`
	Enabled    bool      `json:"enabled"`
	LastRunAt  time.Time `json:"last_run_at"`
	LastStatus string    `json:"last_status"` // "", "completed", "failed"
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// ScheduleRun represents a single execution of a scheduled job.
type ScheduleRun struct {
	ID         int64     `json:"id"`
	ScheduleID int64     `json:"schedule_id"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Status     string    `json:"status"` // "running", "completed", "failed"
	Output     string    `json:"output"`
	ErrorMsg   string    `json:"error_msg"`
}
