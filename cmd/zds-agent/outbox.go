package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/pkg/secfile"
	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

const (
	maxOutboxEntryBytes  = 10 << 20
	maxOutboxBytes       = 64 << 20
	maxOutboxEntries     = 128
	maxOutboxTaskRecords = 1024
)

var errOutboxFull = errors.New("agent result recovery state is full; collection/task admission paused")

// A private SQLite sidecar supplies crash-atomic queue/journal transactions and
// cross-process quota/admission checks using the existing vendored driver. FULL
// synchronous commits retain reports before any network acknowledgement.
type resultOutbox struct {
	conn                    *sql.DB
	mu                      sync.Mutex
	server, agentID, tenant string
}
type outboxEntry struct {
	id, kind, taskID string
	body             []byte
}

func openResultOutbox(path, server, agentID, tenant string) (*resultOutbox, error) {
	if path == "" || agentID == "" {
		return nil, errors.New("agent recovery state requires a state path and enrolled identity")
	}
	u, err := url.Parse(server)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid pinned result destination")
	}
	if err := secfile.MkdirAll(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return nil, errors.New("recovery state must be a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := secfile.Restrict(path); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dbURI := (&url.URL{Scheme: "file", Path: filepath.ToSlash(abs)}).String()
	conn, err := sql.Open("sqlite", dbURI+"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1)
	fail := func(err error) (*resultOutbox, error) { conn.Close(); return nil, err }
	if _, err := conn.Exec(`CREATE TABLE IF NOT EXISTS identity(version INTEGER PRIMARY KEY CHECK(version=1),server TEXT NOT NULL,agent_id TEXT NOT NULL,tenant TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports(sequence INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE,kind TEXT NOT NULL,task_id TEXT NOT NULL DEFAULT '',body BLOB NOT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS task_attempts(task_id TEXT PRIMARY KEY,request_hash TEXT NOT NULL,state TEXT NOT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);`); err != nil {
		return fail(err)
	}
	server = strings.TrimRight(server, "/")
	if _, err := conn.Exec(`INSERT OR IGNORE INTO identity(version,server,agent_id,tenant) VALUES(1,?,?,?)`, server, agentID, tenant); err != nil {
		return fail(err)
	}
	var savedServer, savedAgent, savedTenant string
	if err := conn.QueryRow(`SELECT server,agent_id,tenant FROM identity WHERE version=1`).Scan(&savedServer, &savedAgent, &savedTenant); err != nil {
		return fail(err)
	}
	if savedServer != server || savedAgent != agentID || savedTenant != tenant {
		return fail(errors.New("recovery state identity differs; operator review required"))
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); err == nil {
			if err := secfile.Restrict(path + suffix); err != nil {
				return fail(err)
			}
		}
	}
	return &resultOutbox{conn: conn, server: server, agentID: agentID, tenant: tenant}, nil
}

func (o *resultOutbox) close() error { return o.conn.Close() }

func reserveOutbox(tx *sql.Tx, bytes int, task bool) error {
	// Acquire a write reservation before counting, including across processes.
	if _, err := tx.Exec(`UPDATE identity SET version=version WHERE version=1`); err != nil {
		return err
	}
	var count, used, started, records int
	if err := tx.QueryRow(`SELECT COUNT(*),COALESCE(SUM(length(body)),0) FROM reports`).Scan(&count, &used); err != nil {
		return err
	}
	if err := tx.QueryRow(`SELECT COUNT(*) FROM task_attempts WHERE state='started'`).Scan(&started); err != nil {
		return err
	}
	if task {
		if err := tx.QueryRow(`SELECT COUNT(*) FROM task_attempts`).Scan(&records); err != nil {
			return err
		}
		if records >= maxOutboxTaskRecords {
			return errOutboxFull
		}
	}
	slots := 1
	if bytes > maxOutboxEntryBytes {
		slots = (bytes + maxOutboxEntryBytes - 1) / maxOutboxEntryBytes
	}
	if count+started+slots > maxOutboxEntries || used+started*maxOutboxEntryBytes+bytes > maxOutboxBytes {
		return errOutboxFull
	}
	return nil
}

func (o *resultOutbox) enqueue(kind, taskID string, body []byte) error {
	if len(body) > maxOutboxEntryBytes {
		return errOutboxFull
	}
	tx, err := o.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := reserveOutbox(tx, len(body), false); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO reports(id,kind,task_id,body) VALUES(?,?,?,?)`, uuid.NewString(), kind, taskID, body); err != nil {
		return err
	}
	return tx.Commit()
}

func (o *resultOutbox) beginTask(task agent.AgentTask) (bool, error) {
	if task.TaskID == "" || len(task.TaskID) > 128 {
		return false, errors.New("invalid task identity")
	}
	raw, err := json.Marshal(task)
	if err != nil {
		return false, err
	}
	h := sha256.Sum256(raw)
	digest := hex.EncodeToString(h[:])
	tx, err := o.conn.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := reserveOutbox(tx, maxOutboxEntryBytes, true); err != nil {
		return false, err
	}
	var previous string
	err = tx.QueryRow(`SELECT request_hash FROM task_attempts WHERE task_id=?`, task.TaskID).Scan(&previous)
	if err == nil {
		if previous != digest {
			return false, errors.New("task identity reused with different request")
		}
		return false, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if _, err := tx.Exec(`INSERT INTO task_attempts(task_id,request_hash,state) VALUES(?,?,'started')`, task.TaskID, digest); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (o *resultOutbox) finishTask(taskID string, body []byte) error {
	if len(body) > maxOutboxEntryBytes {
		return errOutboxFull
	}
	tx, err := o.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE task_attempts SET state='finished' WHERE task_id=? AND state='started'`, taskID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("task has no unfinished admitted attempt")
	}
	// beginTask reserved a full entry, so finishing cannot be displaced by
	// unrelated collection results while the command was running.
	if _, err := tx.Exec(`INSERT INTO reports(id,kind,task_id,body) VALUES(?,'task',?,?)`, uuid.NewString(), taskID, body); err != nil {
		return err
	}
	return tx.Commit()
}

func (o *resultOutbox) next(ctx context.Context) (*outboxEntry, error) {
	var e outboxEntry
	err := o.conn.QueryRowContext(ctx, `SELECT id,kind,task_id,CASE WHEN length(body)<=? THEN body ELSE NULL END FROM reports ORDER BY sequence LIMIT 1`, maxOutboxEntryBytes).Scan(&e.id, &e.kind, &e.taskID, &e.body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err == nil && len(e.body) == 0 {
		return nil, errors.New("invalid or oversized retained report")
	}
	return &e, err
}

func (a *Agent) ensureOutbox() (*resultOutbox, error) {
	a.outboxMu.Lock()
	defer a.outboxMu.Unlock()
	if a.cfg == nil || a.state == nil || a.client == nil || strings.TrimRight(a.client.baseURL, "/") != strings.TrimRight(a.cfg.ServerURL, "/") {
		return nil, errors.New("result destination does not match configured identity")
	}
	if a.outbox != nil {
		if a.state == nil || a.cfg == nil || a.client == nil || a.outbox.server != strings.TrimRight(a.cfg.ServerURL, "/") || a.outbox.server != strings.TrimRight(a.client.baseURL, "/") || a.outbox.agentID != a.state.AgentID || a.outbox.tenant != a.cfg.TenantSlug {
			return nil, errors.New("retained report identity no longer matches configured destination")
		}
		return a.outbox, nil
	}
	if a.cfg == nil || a.state == nil || a.cfg.StateFilePath == "" {
		return nil, errors.New("agent recovery state is not configured")
	}
	o, err := openResultOutbox(a.cfg.StateFilePath+".outbox.db", a.cfg.ServerURL, a.state.AgentID, a.cfg.TenantSlug)
	if err != nil {
		return nil, err
	}
	a.outbox = o
	return o, nil
}

func (a *Agent) flushOutbox() error {
	o, err := a.ensureOutbox()
	if err != nil {
		return err
	}
	// One sender, at most eight reports and ten seconds per pass. Server order
	// and identity never change, and there is no fallback to a legacy route.
	if !o.mu.TryLock() {
		return nil
	}
	defer o.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-a.stopCh:
			cancel()
		case <-stopped:
		}
	}()
	for i := 0; i < 8; i++ {
		e, err := o.next(ctx)
		if err != nil || e == nil {
			return err
		}
		switch e.kind {
		case "collection":
			var req agent.ResultSubmission
			if err := json.Unmarshal(e.body, &req); err != nil {
				return errors.New("invalid retained collection report")
			}
			resp, err := a.client.SubmitResultsContext(ctx, &req)
			if err != nil {
				return err
			}
			if !resp.Accepted || req.SubmissionID == "" || resp.SubmissionID != req.SubmissionID {
				return errors.New("report acknowledgement does not bind retained submission")
			}
		case "task":
			var body agent.TaskResultSubmission
			if err := json.Unmarshal(e.body, &body); err != nil {
				return errors.New("invalid retained task report")
			}
			if err := a.client.PostTaskResultV2(ctx, a.state.AgentID, e.taskID, body); err != nil {
				return err
			}
		default:
			return errors.New("unknown retained report kind")
		}
		if _, err := o.conn.ExecContext(ctx, `DELETE FROM reports WHERE id=?`, e.id); err != nil {
			return err
		}
	}
	return nil
}

func (a *Agent) outboxLoop() {
	defer a.wg.Done()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-a.stopCh:
			return
		case <-ticker.C:
			if err := a.flushOutbox(); err != nil {
				fmt.Println("agent result retry pending; retained for recovery")
			}
		}
	}
}
