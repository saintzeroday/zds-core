package store

import (
	"fmt"
	"time"
)

// AsyncJob is the durable status record for an API background operation.
// A running record is never replayed automatically after restart.
type AsyncJob struct {
	ID        string
	Type      string
	Target    string
	Status    string
	Message   string
	StartedAt time.Time
	EndedAt   time.Time
	Error     string
}

func (db *DB) CreateAsyncJob(job AsyncJob) error {
	if job.ID == "" || job.Type == "" || job.Status != "running" || job.StartedAt.IsZero() {
		return fmt.Errorf("invalid async job")
	}
	_, err := db.conn.Exec(`INSERT INTO async_jobs(id,type,target,status,message,started_at,ended_at,error) VALUES(?,?,?,?,?,?,?,?)`,
		job.ID, job.Type, job.Target, job.Status, job.Message, formatAsyncJobTime(job.StartedAt), "", "")
	return err
}

func (db *DB) UpdateAsyncJob(job AsyncJob) error {
	if job.ID == "" || (job.Status != "completed" && job.Status != "failed" && job.Status != "interrupted") || job.EndedAt.IsZero() {
		return fmt.Errorf("invalid terminal async job")
	}
	result, err := db.conn.Exec(`UPDATE async_jobs SET status=?,message=?,ended_at=?,error=? WHERE id=? AND status='running'`,
		job.Status, job.Message, formatAsyncJobTime(job.EndedAt), job.Error, job.ID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return fmt.Errorf("async job %s is not running", job.ID)
	}
	return nil
}

func (db *DB) ListAsyncJobs() ([]AsyncJob, error) {
	rows, err := db.conn.Query(`SELECT id,type,target,status,message,started_at,ended_at,error FROM async_jobs ORDER BY started_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var jobs []AsyncJob
	for rows.Next() {
		var job AsyncJob
		var started, ended string
		if err := rows.Scan(&job.ID, &job.Type, &job.Target, &job.Status, &job.Message, &started, &ended, &job.Error); err != nil {
			return nil, err
		}
		job.StartedAt, err = time.Parse(time.RFC3339Nano, started)
		if err != nil {
			return nil, fmt.Errorf("parsing async job %s start time: %w", job.ID, err)
		}
		if ended != "" {
			job.EndedAt, err = time.Parse(time.RFC3339Nano, ended)
			if err != nil {
				return nil, fmt.Errorf("parsing async job %s end time: %w", job.ID, err)
			}
		}
		jobs = append(jobs, job)
	}
	return jobs, rows.Err()
}

func (db *DB) DeleteAsyncJobsBefore(cutoff time.Time) error {
	_, err := db.conn.Exec(`DELETE FROM async_jobs WHERE status!='running' AND ended_at!='' AND ended_at<?`, formatAsyncJobTime(cutoff))
	return err
}

func formatAsyncJobTime(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000000Z")
}
