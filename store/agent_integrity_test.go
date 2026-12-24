package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/model"
	"github.com/google/uuid"
)

func TestAgentTerminalResultsAreImmutableAndReplayable(t *testing.T) {
	db := mustOpen(t)
	task := &AgentTask{TaskID: "synthetic-task", AgentID: "synthetic-agent", Command: "no_execution"}
	if err := db.InsertAgentTask(task); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAgentTaskResult(task.TaskID, task.AgentID, "", "first evidence", 0, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAgentTaskResult(task.TaskID, task.AgentID, "completed", "first evidence", 0, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAgentTaskResult(task.TaskID, task.AgentID, "pending", "", 0, ""); !errors.Is(err, ErrAgentTaskStatus) {
		t.Fatalf("invalid result: %v", err)
	}
	if err := db.UpdateAgentTaskResult(task.TaskID, task.AgentID, "failed", "second evidence", 1, "error"); !errors.Is(err, ErrAgentTaskConflict) {
		t.Fatalf("conflict: %v", err)
	}
	if err := db.UpdateAgentTaskResult(task.TaskID, "different-agent", "completed", "first evidence", 0, ""); !errors.Is(err, ErrAgentTaskNotFound) {
		t.Fatalf("wrong owner: %v", err)
	}
	if err := db.UpdateAgentTaskResult("missing", task.AgentID, "completed", "", 0, ""); !errors.Is(err, ErrAgentTaskNotFound) {
		t.Fatalf("missing: %v", err)
	}
	// Exact old-poller/old-result SQL shapes are blocked by the storage guard.
	for _, query := range []string{`UPDATE agent_tasks SET status='claimed',claimed_at=CURRENT_TIMESTAMP WHERE task_id='synthetic-task'`, `UPDATE agent_tasks SET status='failed',result='replaced',completed_at=CURRENT_TIMESTAMP WHERE task_id='synthetic-task'`} {
		if _, err := db.conn.Exec(query); err == nil {
			t.Fatal("old writer replaced terminal evidence")
		}
	}
	claimed, err := db.GetPendingAgentTasks(task.AgentID)
	if err != nil || len(claimed) != 0 {
		t.Fatalf("terminal task reappeared: %+v %v", claimed, err)
	}
	rows, err := db.ListAgentTasks(task.AgentID, 1)
	if err != nil || len(rows) != 1 || rows[0].Result != "first evidence" || rows[0].Status != "completed" {
		t.Fatalf("retained evidence: %+v %v", rows, err)
	}
}

func TestConcurrentAgentTaskClaimsHaveNoDuplicates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tasks.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	other, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	for i := 0; i < 125; i++ {
		if err := db.InsertAgentTask(&AgentTask{TaskID: fmt.Sprint(i), AgentID: "owner", Command: "no_execution"}); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	results := make(chan []AgentTask, 4)
	failures := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			source := db
			if i%2 == 1 {
				source = other
			}
			tasks, err := source.GetPendingAgentTasks("owner")
			if err != nil {
				failures <- err
				return
			}
			if len(tasks) > 100 {
				failures <- fmt.Errorf("unbounded claim %d", len(tasks))
			}
			results <- tasks
		}(i)
	}
	wg.Wait()
	close(results)
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	seen := map[string]bool{}
	for tasks := range results {
		for _, task := range tasks {
			if seen[task.TaskID] {
				t.Errorf("duplicate claim %s", task.TaskID)
			}
			seen[task.TaskID] = true
		}
	}
	if len(seen) != 125 {
		t.Fatalf("claimed %d of 125", len(seen))
	}
}

func syntheticSubmissionOwner(t *testing.T, db *DB) string {
	t.Helper()
	id := "synthetic-agent"
	if _, err := db.InsertAgent(&model.Agent{AgentID: id, TenantID: 1, Hostname: "fixture", IPAddress: "192.0.2.10", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAgentSubmissionRollsBackEntireBatchAndAsset(t *testing.T) {
	for _, table := range []string{"software", "findings", "agent_results", "agent_submission_receipts"} {
		t.Run(table, func(t *testing.T) {
			db := mustOpen(t)
			id := syntheticSubmissionOwner(t, db)
			condition := ""
			payload := `[{"name":"first","version":"1"},{"name":"second","version":"1"}]`
			kind := "software_inventory"
			if table == "software" {
				condition = " WHEN NEW.name='second'"
			}
			if table == "findings" {
				condition = " WHEN NEW.port=443"
				payload = `[{"port":80,"protocol":"tcp"},{"port":443,"protocol":"tcp"}]`
				kind = "open_ports"
			}
			if _, err := db.conn.Exec(`CREATE TRIGGER reject_submission BEFORE INSERT ON ` + table + condition + ` BEGIN SELECT RAISE(ABORT,'synthetic batch failure'); END`); err != nil {
				t.Fatal(err)
			}
			err := db.AcceptAgentResults(context.Background(), agent.ResultSubmission{AgentID: id, ScanType: kind, SubmissionID: uuid.NewString(), Results: []byte(payload)})
			if err == nil {
				t.Fatal("partial submission reported success")
			}
			for _, name := range []string{"software", "findings", "assets", "agent_results", "agent_submission_receipts"} {
				var n int
				if err := db.conn.QueryRow(`SELECT COUNT(*) FROM ` + name).Scan(&n); err != nil || n != 0 {
					t.Fatalf("partial %s: %d %v", name, n, err)
				}
			}
		})
	}
}

func TestAgentSubmissionIdentityBindsRawContentAndTenant(t *testing.T) {
	db := mustOpen(t)
	id := syntheticSubmissionOwner(t, db)
	req := agent.ResultSubmission{AgentID: id, ScanType: "software_inventory", SubmissionID: uuid.NewString(), Results: []byte(`[{"name":"first","version":"1"}]`)}
	for i := 0; i < 2; i++ {
		if err := db.AcceptAgentResults(context.Background(), req); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := db.conn.QueryRow(`SELECT COUNT(*) FROM agent_results`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("replay duplicated evidence: %d %v", n, err)
	}
	req.Results = []byte(`[{ "name":"first","version":"1"}]`)
	if err := db.AcceptAgentResults(context.Background(), req); !errors.Is(err, ErrAgentSubmissionConflict) {
		t.Fatalf("raw-content conflict: %v", err)
	}
	if _, err := db.conn.Exec(`INSERT INTO tenants(id,name,slug) VALUES(2,'second','second')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`UPDATE agents SET tenant_id=2 WHERE agent_id=?`, id); err != nil {
		t.Fatal(err)
	}
	req.Results = []byte(`[{"name":"first","version":"1"}]`)
	if err := db.AcceptAgentResults(context.Background(), req); !errors.Is(err, ErrAgentSubmissionConflict) {
		t.Fatalf("tenant rebind conflict: %v", err)
	}
}

func TestInvalidOrCanceledAgentSubmissionHasNoSideEffects(t *testing.T) {
	db := mustOpen(t)
	id := syntheticSubmissionOwner(t, db)
	for _, req := range []agent.ResultSubmission{{AgentID: id, ScanType: "unknown", Results: []byte(`[]`)}, {AgentID: id, ScanType: "software_inventory", Results: []byte(`{}`)}, {AgentID: id, ScanType: "open_ports", SubmissionID: "invalid", Results: []byte(`[]`)}} {
		if err := db.AcceptAgentResults(context.Background(), req); !errors.Is(err, ErrAgentSubmissionInvalid) {
			t.Fatalf("bad payload: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := db.AcceptAgentResults(ctx, agent.ResultSubmission{AgentID: id, ScanType: "software_inventory", Results: []byte(`[]`)}); err == nil {
		t.Fatal("canceled submission succeeded")
	}
	var n int
	if err := db.conn.QueryRow(`SELECT COUNT(*) FROM assets`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("invalid request created assets: %d %v", n, err)
	}
}

func TestAgentIntegrityMigrationPreservesV41AndRollsBackFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.InsertAgentTask(&AgentTask{TaskID: "historical", AgentID: "owner", Command: "no_execution"}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAgentTaskResult("historical", "owner", "completed", "historical evidence", 0, ""); err != nil {
		t.Fatal(err)
	}
	before, err := db.ListAgentTasks("owner", 1)
	if err != nil {
		t.Fatal(err)
	}
	// The new migration adds only a trigger/table; this creates an exact
	// synthetic V41 schema before testing the upgrade and interrupted DDL.
	if _, err := db.conn.Exec(`DROP TRIGGER agent_task_terminal_immutable;DROP TABLE agent_submission_receipts;DELETE FROM schema_migrations WHERE version=42`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.conn.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(migrationV42 + `; SELECT * FROM synthetic_missing_migration_table`); err == nil {
		t.Fatal("synthetic migration interruption did not fail")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.conn.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name IN ('agent_task_terminal_immutable','agent_submission_receipts')`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("partial migration survived: %d %v", n, err)
	}
	db.Close()
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	after, err := db.ListAgentTasks("owner", 1)
	if err != nil || len(after) != 1 || after[0].ID != before[0].ID || after[0].Result != before[0].Result || after[0].CompletedAt != before[0].CompletedAt {
		t.Fatalf("upgrade rewrote evidence: %+v %v", after, err)
	}
	if _, err := db.conn.Exec(`UPDATE agent_tasks SET status='claimed' WHERE task_id='historical'`); err == nil {
		t.Fatal("upgraded storage permits stale old claim")
	}
}

func TestPendingTaskClaimBoundsBytesAndPreservesOversizedHistory(t *testing.T) {
	db := mustOpen(t)
	if err := db.InsertAgentTask(&AgentTask{TaskID: "new-large", AgentID: "owner", Command: "no_execution", Params: strings.Repeat("x", MaxAgentTaskParamsBytes+1)}); !errors.Is(err, ErrAgentTaskSize) {
		t.Fatalf("unbounded admission: %v", err)
	}
	if _, err := db.conn.Exec(`INSERT INTO agent_tasks(task_id,agent_id,command,params) VALUES('old-large','owner','no_execution',?)`, strings.Repeat("x", MaxAgentTaskParamsBytes+1)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		if err := db.InsertAgentTask(&AgentTask{TaskID: fmt.Sprint(i), AgentID: "owner", Command: "no_execution", Params: strings.Repeat("\x01", MaxAgentTaskParamsBytes)}); err != nil {
			t.Fatal(err)
		}
	}
	tasks, err := db.GetPendingAgentTasks("owner")
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) == 0 || len(tasks) >= 30 {
		t.Fatalf("byte budget not applied: %d tasks", len(tasks))
	}
	bytes := 0
	for i, task := range tasks {
		bytes += len(task.Params) + len(task.Command) + len(task.TaskID) + 1024
		if i > 0 && tasks[i-1].ID >= task.ID {
			t.Fatal("FIFO order changed")
		}
	}
	if bytes > 1<<20 {
		t.Fatalf("claimed %d raw bytes", bytes)
	}
	var status string
	if err := db.conn.QueryRow(`SELECT status FROM agent_tasks WHERE task_id='old-large'`).Scan(&status); err != nil || status != "pending" {
		t.Fatalf("oversized history was changed/claimed: %q %v", status, err)
	}
}

func TestAgentSubmissionEmptyIPDoesNotGuessSharedAsset(t *testing.T) {
	for _, kind := range []string{"software_inventory", "open_ports"} {
		t.Run(kind, func(t *testing.T) {
			db := mustOpen(t)
			id := syntheticSubmissionOwner(t, db)
			if _, err := db.conn.Exec(`UPDATE agents SET ip_address='' WHERE agent_id=?`, id); err != nil {
				t.Fatal(err)
			}
			if _, err := db.InsertAgent(&model.Agent{AgentID: "second", TenantID: 1, Hostname: "different endpoint", Status: "active"}); err != nil {
				t.Fatal(err)
			}
			first, second := `[{"name":"first","version":"1"}]`, `[{"name":"second","version":"1"}]`
			if kind == "open_ports" {
				first, second = `[{"port":80,"protocol":"tcp"}]`, `[{"port":443,"protocol":"tcp"}]`
			}
			req := agent.ResultSubmission{AgentID: id, ScanType: kind, SubmissionID: uuid.NewString(), Results: []byte(first)}
			if err := db.AcceptAgentResults(context.Background(), req); err != nil {
				t.Fatal(err)
			}
			if err := db.AcceptAgentResults(context.Background(), agent.ResultSubmission{AgentID: "second", ScanType: kind, SubmissionID: uuid.NewString(), Results: []byte(second)}); err == nil {
				t.Fatal("distinct empty-IP agents merged into one asset")
			}
			if err := db.AcceptAgentResults(context.Background(), req); err != nil {
				t.Fatalf("original exact replay failed: %v", err)
			}
			for _, table := range []string{"assets", "agent_results", "agent_submission_receipts"} {
				var n int
				if err := db.conn.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil || n != 1 {
					t.Fatalf("changed retained %s: %d %v", table, n, err)
				}
			}
		})
	}
}
