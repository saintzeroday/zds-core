// jobs.go provides an in-memory job tracker for async operations.
//
// Long-running operations (discovery, port scan, pipeline, vuln sync, EDR sync,
// IOC sync, AD scan) run in background goroutines. The API returns a job_id
// immediately (HTTP 202 Accepted) and clients poll GET /api/v1/jobs/{id} for
// status updates.
//
// NewServer uses durable status storage. NewJobTracker remains available for
// isolated callers and tests that do not require persistence. Restored running
// jobs are marked interrupted and are never replayed automatically.
package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/store"
)

// JobStatus tracks an async operation.
type JobStatus struct {
	ID        string    `json:"id"`
	TenantID  int64     `json:"tenant_id,omitempty"`
	Type      string    `json:"type"`   // "discovery", "portscan", "pipeline", "vuln-sync", "ad-scan", "edr-sync", "ioc-sync"
	Status    string    `json:"status"` // "running", "completed", "failed", "interrupted"
	Target    string    `json:"target"`
	Message   string    `json:"message"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// JobTracker manages async jobs.
type JobTracker struct {
	mu        sync.RWMutex
	jobs      map[string]*JobStatus
	seq       int
	persist   jobPersistence
	initError error
}

type jobPersistence interface {
	CreateAsyncJob(store.AsyncJob) error
	UpdateAsyncJob(store.AsyncJob) error
	ListAsyncJobs() ([]store.AsyncJob, error)
	DeleteAsyncJobsBefore(time.Time) error
}

// NewJobTracker creates a new job tracker.
func NewJobTracker() *JobTracker {
	return &JobTracker{jobs: make(map[string]*JobStatus)}
}

// NewPersistentJobTracker restores durable status records without replaying
// operations. A job that was running during restart becomes interrupted and
// must be inspected before an operator starts a replacement operation.
func NewPersistentJobTracker(db *store.DB) *JobTracker {
	jt := NewJobTracker()
	jt.persist = db
	if db == nil {
		jt.initError = fmt.Errorf("job persistence database is required")
		return jt
	}
	records, err := db.ListAsyncJobs()
	if err != nil {
		jt.initError = fmt.Errorf("restoring async job status: %w", err)
		return jt
	}
	for _, record := range records {
		if record.Status == "running" {
			record.Status = "interrupted"
			record.Message = "server restarted while operation was active; inspect side effects before retrying"
			record.Error = record.Message
			record.EndedAt = time.Now().UTC()
			if err := db.UpdateAsyncJob(record); err != nil {
				jt.initError = fmt.Errorf("marking interrupted async job %s: %w", record.ID, err)
				return jt
			}
		}
		status := &JobStatus{ID: record.ID, Type: record.Type, Target: record.Target, Status: record.Status,
			Message: record.Message, StartedAt: record.StartedAt, EndedAt: record.EndedAt, Error: record.Error}
		jt.jobs[status.ID] = status
	}
	return jt
}

// Start registers a new running job for tenant 1 and returns its ID.
func (jt *JobTracker) Start(jobType, target string) (string, error) {
	return jt.StartForTenant(1, jobType, target)
}

// StartForTenant registers a new running job scoped to tenantID and returns its ID.
func (jt *JobTracker) StartForTenant(tenantID int64, jobType, target string) (string, error) {
	if tenantID <= 0 {
		tenantID = 1
	}
	jt.mu.Lock()
	defer jt.mu.Unlock()
	if jt.initError != nil {
		return "", jt.initError
	}
	jt.reapLocked()
	started := time.Now().UTC()
	id := ""
	if jt.persist != nil {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", fmt.Errorf("generating async job ID: %w", err)
		}
		id = "job-" + hex.EncodeToString(raw[:])
	} else {
		jt.seq++
		id = fmt.Sprintf("job-%d", jt.seq)
	}
	job := &JobStatus{
		ID:        id,
		TenantID:  tenantID,
		Type:      jobType,
		Status:    "running",
		Target:    target,
		StartedAt: started,
	}
	if jt.persist != nil {
		if err := jt.persist.CreateAsyncJob(toStoredJob(job)); err != nil {
			return "", fmt.Errorf("persisting async job: %w", err)
		}
	}
	jt.jobs[id] = job
	return id, nil
}

// reapLocked evicts finished jobs older than an hour once the map grows past a
// threshold, so a long-running server doesn't accumulate jobs forever. Running
// jobs and recent finished ones are always kept. Caller must hold jt.mu.
func (jt *JobTracker) reapLocked() {
	if len(jt.jobs) < 256 {
		return
	}
	cutoff := time.Now().Add(-1 * time.Hour)
	for id, j := range jt.jobs {
		if j.Status != "running" && !j.EndedAt.IsZero() && j.EndedAt.Before(cutoff) {
			delete(jt.jobs, id)
		}
	}
	if jt.persist != nil {
		if err := jt.persist.DeleteAsyncJobsBefore(cutoff); err != nil {
			log.Printf("[!] reaping completed async jobs: %v", err)
		}
	}
}

// Complete marks a job as completed with a summary message.
func (jt *JobTracker) Complete(id, message string) {
	jt.mu.Lock()
	defer jt.mu.Unlock()
	if j, ok := jt.jobs[id]; ok {
		j.Status = "completed"
		j.Message = message
		j.EndedAt = time.Now()
		jt.persistTerminal(j)
	}
}

// Fail marks a job as failed with an error message.
func (jt *JobTracker) Fail(id, errMsg string) {
	jt.mu.Lock()
	defer jt.mu.Unlock()
	if j, ok := jt.jobs[id]; ok {
		j.Status = "failed"
		j.Error = errMsg
		j.EndedAt = time.Now()
		jt.persistTerminal(j)
	}
}

func (jt *JobTracker) persistTerminal(job *JobStatus) {
	if jt.persist != nil {
		if err := jt.persist.UpdateAsyncJob(toStoredJob(job)); err != nil {
			log.Printf("[!] persisting terminal async job %s: %v", job.ID, err)
		}
	}
}

func toStoredJob(job *JobStatus) store.AsyncJob {
	return store.AsyncJob{ID: job.ID, Type: job.Type, Target: job.Target, Status: job.Status,
		Message: job.Message, StartedAt: job.StartedAt, EndedAt: job.EndedAt, Error: job.Error}
}

// Update sets the in-progress message for a running job.
func (jt *JobTracker) Update(id, message string) {
	jt.mu.Lock()
	defer jt.mu.Unlock()
	if j, ok := jt.jobs[id]; ok {
		j.Message = message
	}
}

// Get returns a copy of the job status, or nil if not found.
func (jt *JobTracker) Get(id string) *JobStatus {
	jt.mu.RLock()
	defer jt.mu.RUnlock()
	if j, ok := jt.jobs[id]; ok {
		cp := *j
		return &cp
	}
	return nil
}

// GetForTenant returns a copy of the job status only if it belongs to tenantID.
func (jt *JobTracker) GetForTenant(id string, tenantID int64) *JobStatus {
	j := jt.Get(id)
	if j == nil {
		return nil
	}
	jobTID := j.TenantID
	if jobTID <= 0 {
		jobTID = 1
	}
	if tenantID > 0 && jobTID != tenantID {
		return nil
	}
	return j
}

// List returns a snapshot of all jobs.
func (jt *JobTracker) List() []JobStatus {
	jt.mu.RLock()
	defer jt.mu.RUnlock()
	list := make([]JobStatus, 0, len(jt.jobs))
	for _, j := range jt.jobs {
		list = append(list, *j)
	}
	return list
}

// ListForTenant returns a snapshot of jobs belonging to tenantID.
func (jt *JobTracker) ListForTenant(tenantID int64) []JobStatus {
	jt.mu.RLock()
	defer jt.mu.RUnlock()
	list := make([]JobStatus, 0, len(jt.jobs))
	for _, j := range jt.jobs {
		jobTID := j.TenantID
		if jobTID <= 0 {
			jobTID = 1
		}
		if tenantID <= 0 || jobTID == tenantID {
			list = append(list, *j)
		}
	}
	return list
}
