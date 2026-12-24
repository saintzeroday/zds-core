package store

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func workflowRows(t *testing.T, db *DB) (int64, ExecutionRow) {
	t.Helper()
	wf, err := db.InsertWorkflow(1, "synthetic workflow", "", "manual", "{}", "[]")
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.InsertExecution(wf, 1, "paused", "synthetic", `[{"status":"awaiting_approval","frozen":{"version":1}}]`)
	if err != nil {
		t.Fatal(err)
	}
	row, err := db.GetExecutionScoped(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	return wf, *row
}
func TestWorkflowDurableCASAcrossHandles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.sqlite")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	wf, before := workflowRows(t, a)
	after := before
	after.Status = "running"
	after.StepsJSON = `[{"status":"approved","frozen":{"version":1}}]`
	start := make(chan struct{})
	results := make(chan error, 16)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			db := a
			if i%2 == 1 {
				db = b
			}
			results <- db.CompareAndSwapExecution(before, after)
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		} else if !errors.Is(err, ErrWorkflowConflict) {
			t.Fatalf("unexpected failure: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("winners %d", wins)
	}
	if _, err = a.GetExecutionScoped(before.ID, 2); !errors.Is(err, ErrWorkflowConflict) {
		t.Fatalf("tenant leak: %v", err)
	}
	if err = a.UpdateExecution(before.ID, "completed", "[]", "", nil); !errors.Is(err, ErrWorkflowConflict) {
		t.Fatalf("legacy stale overwrite: %v", err)
	}
	terminal := after
	now := time.Now()
	terminal.Status = "completed"
	terminal.CompletedAt = &now
	if err = a.CompareAndSwapExecution(after, terminal); err != nil {
		t.Fatal(err)
	}
	if err = b.CompareAndSwapExecution(after, terminal); !errors.Is(err, ErrWorkflowConflict) {
		t.Fatalf("terminal replay: %v", err)
	}
	row, err := b.GetWorkflow(wf, 1)
	if err != nil || row.RunCount != 1 {
		t.Fatalf("count: %v %v", row, err)
	}
}

func TestWorkflowDurableAtomicCompletionFailures(t *testing.T) {
	for _, stage := range []string{"state", "counter", "commit"} {
		t.Run(stage, func(t *testing.T) {
			db := mustOpen(t)
			wf, before := workflowRows(t, db)
			var statement string
			switch stage {
			case "state":
				statement = `CREATE TRIGGER synthetic_failure BEFORE UPDATE ON workflow_executions BEGIN SELECT RAISE(ABORT,'synthetic state failure'); END`
			case "counter":
				statement = `CREATE TRIGGER synthetic_failure BEFORE UPDATE OF run_count ON workflows BEGIN SELECT RAISE(ABORT,'synthetic counter failure'); END`
			case "commit":
				if _, err := db.conn.Exec(`CREATE TABLE synthetic_commit_guard(id INTEGER REFERENCES tenants(id) DEFERRABLE INITIALLY DEFERRED)`); err != nil {
					t.Fatal(err)
				}
				statement = `CREATE TRIGGER synthetic_failure AFTER UPDATE OF run_count ON workflows BEGIN INSERT INTO synthetic_commit_guard VALUES(999999); END`
			}
			if _, err := db.conn.Exec(statement); err != nil {
				t.Fatal(err)
			}
			after := before
			now := time.Now()
			after.Status = "completed"
			after.CompletedAt = &now
			after.StepsJSON = `[{"status":"completed","frozen":{"version":1}}]`
			if err := db.CompareAndSwapExecution(before, after); err == nil {
				t.Fatal("injected failure hidden")
			}
			row, err := db.GetExecutionScoped(before.ID, 1)
			if err != nil {
				t.Fatal(err)
			}
			if row.Status != before.Status || row.StepsJSON != before.StepsJSON || row.CompletedAt != nil {
				t.Fatal("partial completion persisted")
			}
			w, err := db.GetWorkflow(wf, 1)
			if err != nil || w.RunCount != 0 {
				t.Fatalf("partial count persisted: %v %v", w, err)
			}
			if _, err = db.conn.Exec(`DROP TRIGGER synthetic_failure`); err != nil {
				t.Fatal(err)
			}
			if err = db.CompareAndSwapExecution(before, after); err != nil {
				t.Fatal(err)
			}
			w, err = db.GetWorkflow(wf, 1)
			if err != nil || w.RunCount != 1 {
				t.Fatalf("completion retry: %v %v", w, err)
			}
		})
	}
}

func TestWorkflowDurableRejectScopeAndStaleState(t *testing.T) {
	for _, kind := range []string{"tenant", "id", "workflow", "status", "steps", "error", "terminal before", "completion missing", "nonterminal completed", "empty steps"} {
		t.Run(kind, func(t *testing.T) {
			db := mustOpen(t)
			_, original := workflowRows(t, db)
			before := original
			after := original
			after.Status = "running"
			switch kind {
			case "tenant":
				before.TenantID = 2
				after.TenantID = 2
			case "id":
				before.ID++
				after.ID++
			case "workflow":
				before.WorkflowID++
				after.WorkflowID++
			case "status":
				before.Status = "running"
			case "steps":
				before.StepsJSON = "[]"
			case "error":
				before.Error = "changed"
			case "terminal before":
				before.Status = "completed"
			case "completion missing":
				after.Status = "completed"
			case "nonterminal completed":
				now := time.Now()
				after.CompletedAt = &now
			case "empty steps":
				after.StepsJSON = ""
			}
			if err := db.CompareAndSwapExecution(before, after); !errors.Is(err, ErrWorkflowConflict) {
				t.Fatalf("invalid CAS accepted: %v", err)
			}
			row, err := db.GetExecutionScoped(original.ID, 1)
			if err != nil || row.Status != original.Status || row.StepsJSON != original.StepsJSON {
				t.Fatalf("invalid CAS changed row: %v", err)
			}
		})
	}
}

func TestWorkflowDurableInsertOwnership(t *testing.T) {
	db := mustOpen(t)
	wf, _ := workflowRows(t, db)
	for _, ids := range [][2]int64{{wf, 2}, {wf, 0}, {wf + 100, 1}} {
		if _, err := db.InsertExecution(ids[0], ids[1], "running", "synthetic", "[]"); err == nil {
			t.Fatalf("invalid ownership accepted: %v", ids)
		}
	}
}
