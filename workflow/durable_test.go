package workflow

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/saintzeroday/zds-core/store"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type failingWorkflowStore struct {
	*mockStore
	failUpdate, failCount bool
}

func (s *failingWorkflowStore) UpdateExecution(id int64, status, steps, message string, done *time.Time) error {
	if s.failUpdate {
		return errors.New("synthetic update failure")
	}
	return s.mockStore.UpdateExecution(id, status, steps, message, done)
}
func (s *failingWorkflowStore) IncrementWorkflowRunCount(id int64) error {
	if s.failCount {
		return errors.New("synthetic count failure")
	}
	return s.mockStore.IncrementWorkflowRunCount(id)
}
func TestDurableRegressionLegacyApproval(t *testing.T) {
	if err := NewEngine(newMockStore()).ApproveStep(999, 4, "host"); err == nil {
		t.Fatal("legacy approval falsely succeeded")
	}
}
func TestDurableRegressionPersistenceErrors(t *testing.T) {
	for _, which := range []string{"update", "count"} {
		t.Run(which, func(t *testing.T) {
			s := &failingWorkflowStore{mockStore: newMockStore(), failUpdate: which == "update", failCount: which == "count"}
			_, err := NewEngine(s).Execute(&Workflow{ID: 1, TenantID: 1, Steps: []WorkflowStep{{StepNumber: 1, Action: "notify"}}}, "synthetic")
			if err == nil {
				t.Fatal("persistence failure falsely succeeded")
			}
		})
	}
}
func TestDurableRegressionConfiguredMissing(t *testing.T) {
	e := NewEngine(newMockStore())
	e.SetRegistry(NewActionRegistry())
	x, err := e.Execute(&Workflow{ID: 1, TenantID: 1, Steps: []WorkflowStep{{StepNumber: 1, Action: "notify"}}}, "synthetic")
	if err == nil && x.Status != "failed" {
		t.Fatal("configured missing executor simulated success")
	}
}

// All dispatch tests use this synthetic function adapter; no built-in action is
// invoked and no test opens a socket or reads an application database.
type syntheticAction func(context.Context, ActionConfig) (*ActionResult, error)

func (f syntheticAction) Execute(ctx context.Context, cfg ActionConfig) (*ActionResult, error) {
	return f(ctx, cfg)
}

func durableFixture(t *testing.T) (*store.DB, string, *Workflow) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "synthetic.sqlite")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	id, err := db.InsertWorkflow(1, "frozen workflow", "", "manual", "{}", "[]")
	if err != nil {
		t.Fatal(err)
	}
	return db, path, &Workflow{ID: id, TenantID: 1, Name: "frozen workflow", Steps: []WorkflowStep{
		{StepNumber: 1, Name: "first", Action: "synthetic", Config: map[string]string{"value": "original"}, TimeoutSecs: 4, OnFailure: "stop"},
		{StepNumber: 2, Name: "approval", Action: "synthetic", RequireApproval: true, Config: map[string]string{"value": "approved original"}, TimeoutSecs: 7, OnFailure: "stop"},
		{StepNumber: 3, Name: "last", Action: "synthetic", TimeoutSecs: 2, OnFailure: "stop"},
	}}
}
func scopedFixture(t *testing.T, db DurableStore, tenant int64, actors []string, a syntheticAction) *Engine {
	t.Helper()
	e, err := NewScopedEngine(db, tenant, actors)
	if err != nil {
		t.Fatal(err)
	}
	if a != nil {
		r := NewActionRegistry()
		r.Register("synthetic", a)
		e.SetRegistry(r)
	}
	return e
}
func readFixture(t *testing.T, db *store.DB, id int64) *Execution {
	t.Helper()
	r, err := db.GetExecutionScoped(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	x := &Execution{ID: r.ID, Status: r.Status, CompletedAt: r.CompletedAt, Error: r.Error}
	if err = json.Unmarshal([]byte(r.StepsJSON), &x.Steps); err != nil {
		t.Fatal(err)
	}
	return x
}
func fixtureSQL(t *testing.T, path, statement string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(statement, args...); err != nil {
		t.Fatal(err)
	}
}
func countFixture(t *testing.T, db *store.DB, wf int64, want int) {
	t.Helper()
	r, err := db.GetWorkflow(wf, 1)
	if err != nil || r == nil {
		t.Fatalf("workflow: %v %v", r, err)
	}
	if r.RunCount != want {
		t.Fatalf("count %d want %d", r.RunCount, want)
	}
}

func TestDurablePauseReopenApprovalFrozen(t *testing.T) {
	db, path, wf := durableFixture(t)
	var calls atomic.Int32
	actors := []string{"reviewer"}
	action := syntheticAction(func(ctx context.Context, cfg ActionConfig) (*ActionResult, error) {
		n := calls.Add(1)
		if cfg.TenantID != 1 || cfg.WorkflowName != "frozen workflow" || cfg.TriggerEvent != "original event" {
			t.Error("scope/context changed")
		}
		if n == 2 {
			if cfg.Config["value"] != "approved original" || cfg.StepName != "approval" {
				t.Error("template/caller changed resumed action")
			}
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > 7*time.Second || time.Until(deadline) < 6*time.Second {
				t.Error("frozen timeout lost")
			}
		}
		if cfg.Config != nil {
			cfg.Config["value"] = "executor mutation"
		}
		return &ActionResult{Output: "synthetic only"}, nil
	})
	e := scopedFixture(t, db, 1, actors, action)
	actors[0] = "intruder"
	x, err := e.Execute(wf, "original event")
	if err != nil || x.Status != "paused" || calls.Load() != 1 {
		t.Fatalf("pause: %v %v", x, err)
	}
	id := x.ID
	if readFixture(t, db, id).Steps[0].Frozen.Step.Config["value"] != "original" {
		t.Fatal("executor mutated stored configuration")
	}
	countFixture(t, db, wf.ID, 0)
	wf.Steps[1].Config["value"] = "mutated"
	wf.Steps[1].RequireApproval = false
	wf.Steps[1].OnFailure = "continue"
	wf.Steps[1].TimeoutSecs = 1
	wf.Name = "mutated"
	x.Steps[1].Frozen.Approvers[0] = "intruder"
	x.Steps[1].Frozen.Step.Config["value"] = "returned mutation"
	x.Steps[1].Status = "approved"
	fixtureSQL(t, path, `UPDATE workflows SET name='edited template',steps_json='[]' WHERE id=?`, wf.ID)
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e = scopedFixture(t, db, 1, []string{"reviewer", "intruder"}, action)
	for _, tt := range []struct {
		name       string
		tenant, id int64
		step       int
		actor      string
	}{
		{"wrong tenant", 2, id, 2, "reviewer"}, {"wrong execution", 1, id + 100, 2, "reviewer"}, {"wrong step", 1, id, 3, "reviewer"},
		{"empty actor", 1, id, 2, ""}, {"wrong actor", 1, id, 2, "intruder"}, {"whitespace actor", 1, id, 2, " reviewer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := e.ApproveStepScoped(context.Background(), tt.tenant, tt.id, tt.step, tt.actor); err == nil {
				t.Fatal("invalid approval accepted")
			}
		})
	}
	if _, err = e.Resume(context.Background(), 1, id); err == nil {
		t.Fatal("paused run resumed without approval")
	}
	approved, err := e.ApproveStepScoped(context.Background(), 1, id, 2, "reviewer")
	if err != nil || approved.Steps[1].Status != "approved" || calls.Load() != 1 {
		t.Fatalf("approval dispatched or failed: %v", err)
	}
	if _, err = e.ApproveStepScoped(context.Background(), 1, id, 2, "reviewer"); err == nil {
		t.Fatal("approval replay accepted")
	}
	// Recreate once more between durable approval and resume.
	e = scopedFixture(t, db, 1, []string{"reviewer"}, action)
	done, err := e.Resume(context.Background(), 1, id)
	if err != nil || done.Status != "completed" || calls.Load() != 3 {
		t.Fatalf("resume: %v %v calls=%d", done, err, calls.Load())
	}
	if done.Steps[1].ApprovedBy != "reviewer" || done.Steps[1].Frozen.Step.OnFailure != "stop" {
		t.Fatal("approval or frozen policy lost")
	}
	if _, err = e.Resume(context.Background(), 1, id); err == nil {
		t.Fatal("terminal resume accepted")
	}
	countFixture(t, db, wf.ID, 1)
	if _, err = db.GetExecutionScoped(id, 2); err == nil {
		t.Fatal("cross tenant frozen state exposed")
	}
	if err = db.UpdateExecution(id, "running", "[]", "", nil); err == nil {
		t.Fatal("legacy stale writer overwrote frozen execution")
	}
}

func TestDurableConcurrentApprovalAndResume(t *testing.T) {
	db, path, wf := durableFixture(t)
	wf.Steps = wf.Steps[1:2]
	db2, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	var calls atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	action := syntheticAction(func(context.Context, ActionConfig) (*ActionResult, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		return &ActionResult{Output: "synthetic only"}, nil
	})
	a := scopedFixture(t, db, 1, []string{"reviewer", "other"}, action)
	b := scopedFixture(t, db2, 1, []string{"reviewer", "other"}, action)
	x, err := a.Execute(wf, "event")
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 12)
	for i := 0; i < 12; i++ {
		go func(i int) {
			<-start
			e := a
			if i%2 == 1 {
				e = b
			}
			actor := "reviewer"
			if i%3 == 0 {
				actor = "other"
			}
			_, err := e.ApproveStepScoped(context.Background(), 1, x.ID, 2, actor)
			results <- err
		}(i)
	}
	close(start)
	wins := 0
	for i := 0; i < 12; i++ {
		if <-results == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("approval winners %d", wins)
	}
	resumed := make(chan error, 1)
	go func() { _, err := a.Resume(context.Background(), 1, x.ID); resumed <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("executor not entered")
	}
	for i := 0; i < 12; i++ {
		go func() { _, err := b.Resume(context.Background(), 1, x.ID); results <- err }()
	}
	for i := 0; i < 12; i++ {
		if err := <-results; err == nil {
			t.Error("duplicate resume accepted")
		}
	}
	persisted := readFixture(t, db2, x.ID)
	if persisted.Steps[0].Status != "running" || persisted.Steps[0].ApprovedBy == "" {
		t.Fatal("dispatch occurred before persisted claim")
	}
	if _, err = b.CancelExecutionScoped(context.Background(), 1, x.ID); err == nil {
		t.Error("in-flight cancellation claimed safety")
	}
	close(release)
	if err = <-resumed; err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("duplicate dispatch %d", calls.Load())
	}
	countFixture(t, db, wf.ID, 1)
}

type faultDurableStore struct {
	*store.DB
	fail func(store.ExecutionRow, store.ExecutionRow) bool
}

func (s *faultDurableStore) CompareAndSwapExecution(before, after store.ExecutionRow) error {
	if s.fail != nil && s.fail(before, after) {
		return errors.New("synthetic state persistence failure")
	}
	return s.DB.CompareAndSwapExecution(before, after)
}
func TestDurablePersistenceFailureStopsDispatch(t *testing.T) {
	for _, stage := range []string{"initial", "claim", "pause", "result", "continue result", "completion", "count", "commit"} {
		t.Run(stage, func(t *testing.T) {
			db, path, wf := durableFixture(t)
			var calls atomic.Int32
			if stage != "pause" {
				wf.Steps[1].RequireApproval = false
			}
			action := syntheticAction(func(context.Context, ActionConfig) (*ActionResult, error) {
				calls.Add(1)
				if stage == "continue result" {
					return nil, errors.New("synthetic action failure")
				}
				return &ActionResult{Output: "synthetic only"}, nil
			})
			if stage == "continue result" {
				wf.Steps[0].OnFailure = "continue"
			}
			switch stage {
			case "initial":
				fixtureSQL(t, path, `CREATE TRIGGER fail_initial BEFORE INSERT ON workflow_executions BEGIN SELECT RAISE(ABORT,'synthetic initial failure'); END`)
			case "claim":
				fixtureSQL(t, path, `CREATE TRIGGER fail_claim BEFORE UPDATE ON workflow_executions WHEN json_extract(NEW.steps_json,'$[0].status')='running' BEGIN SELECT RAISE(ABORT,'synthetic claim failure'); END`)
			case "pause":
				fixtureSQL(t, path, `CREATE TRIGGER fail_pause BEFORE UPDATE ON workflow_executions WHEN NEW.status='paused' BEGIN SELECT RAISE(ABORT,'synthetic pause failure'); END`)
			case "result":
				fixtureSQL(t, path, `CREATE TRIGGER fail_result BEFORE UPDATE ON workflow_executions WHEN json_extract(NEW.steps_json,'$[0].status')='completed' BEGIN SELECT RAISE(ABORT,'synthetic result failure'); END`)
			case "continue result":
				fixtureSQL(t, path, `CREATE TRIGGER fail_result BEFORE UPDATE ON workflow_executions WHEN json_extract(NEW.steps_json,'$[0].status')='failed' BEGIN SELECT RAISE(ABORT,'synthetic failed-result failure'); END`)
			case "completion":
				fixtureSQL(t, path, `CREATE TRIGGER fail_completion BEFORE UPDATE ON workflow_executions WHEN NEW.status='completed' BEGIN SELECT RAISE(ABORT,'synthetic completion failure'); END`)
			case "count":
				fixtureSQL(t, path, `CREATE TRIGGER fail_count BEFORE UPDATE OF run_count ON workflows BEGIN SELECT RAISE(ABORT,'synthetic count failure'); END`)
			case "commit":
				fixtureSQL(t, path, `CREATE TABLE synthetic_commit_guard (id INTEGER REFERENCES tenants(id) DEFERRABLE INITIALLY DEFERRED)`)
				fixtureSQL(t, path, `CREATE TRIGGER fail_commit AFTER UPDATE OF run_count ON workflows BEGIN INSERT INTO synthetic_commit_guard VALUES(99999); END`)
			}
			e := scopedFixture(t, db, 1, []string{"reviewer"}, action)
			x, err := e.Execute(wf, "event")
			if err == nil || x != nil {
				t.Fatalf("database failure returned success: %v %v", x, err)
			}
			want := int32(3)
			if stage == "initial" || stage == "claim" {
				want = 0
			} else if stage == "pause" || stage == "result" || stage == "continue result" {
				want = 1
			}
			if calls.Load() != want {
				t.Fatalf("calls %d want %d", calls.Load(), want)
			}
			countFixture(t, db, wf.ID, 0)
			rows, err := db.ListExecutions(1)
			if err != nil {
				t.Fatal(err)
			}
			if stage == "initial" {
				if len(rows) != 0 {
					t.Fatal("failed insertion persisted")
				}
				return
			}
			row := rows[0]
			if row.CompletedAt != nil || row.Status == "completed" {
				t.Fatal("failed terminal transaction committed")
			}
			// Remove the injection. Claims interrupted during result persistence remain
			// ambiguous; safe pre-dispatch or all-completed states alone may resume.
			switch stage {
			case "initial":
			case "claim":
				fixtureSQL(t, path, `DROP TRIGGER fail_claim`)
			case "pause":
				fixtureSQL(t, path, `DROP TRIGGER fail_pause`)
			case "result", "continue result":
				fixtureSQL(t, path, `DROP TRIGGER fail_result`)
			case "completion":
				fixtureSQL(t, path, `DROP TRIGGER fail_completion`)
			case "count":
				fixtureSQL(t, path, `DROP TRIGGER fail_count`)
			case "commit":
				fixtureSQL(t, path, `DROP TRIGGER fail_commit`)
			}
			e = scopedFixture(t, db, 1, []string{"reviewer"}, action)
			_, err = e.Resume(context.Background(), 1, row.ID)
			if stage == "result" || stage == "continue result" {
				if err == nil || calls.Load() != want {
					t.Fatal("ambiguous action retried")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if stage == "completion" || stage == "count" || stage == "commit" {
					if calls.Load() != want {
						t.Fatal("completed action replayed")
					}
					countFixture(t, db, wf.ID, 1)
				}
			}
		})
	}
}

func TestDurableApprovalFailureAndCancellationHistory(t *testing.T) {
	db, _, wf := durableFixture(t)
	var calls atomic.Int32
	fs := &faultDurableStore{DB: db}
	e := scopedFixture(t, fs, 1, []string{"reviewer"}, func(context.Context, ActionConfig) (*ActionResult, error) {
		calls.Add(1)
		return &ActionResult{Output: "synthetic only"}, nil
	})
	x, err := e.Execute(wf, "event")
	if err != nil {
		t.Fatal(err)
	}
	before := readFixture(t, db, x.ID)
	b, _ := json.Marshal(before.Steps)
	fs.fail = func(_, after store.ExecutionRow) bool { return after.Status == "running" }
	if _, err = e.ApproveStepScoped(context.Background(), 1, x.ID, 2, "reviewer"); err == nil {
		t.Fatal("approval persistence failure hidden")
	}
	after := readFixture(t, db, x.ID)
	a, _ := json.Marshal(after.Steps)
	if string(a) != string(b) || calls.Load() != 1 {
		t.Fatal("failed approval changed state or dispatched")
	}
	fs.fail = nil
	if _, err = e.CancelExecutionScoped(context.Background(), 2, x.ID); err == nil {
		t.Fatal("wrong tenant cancellation accepted")
	}
	cancelled, err := e.CancelExecutionScoped(context.Background(), 1, x.ID)
	if err != nil || cancelled.Status != "cancelled" {
		t.Fatal(err)
	}
	a, _ = json.Marshal(cancelled.Steps)
	if string(a) != string(b) {
		t.Fatal("cancellation erased step history")
	}
	if _, err = e.Resume(context.Background(), 1, x.ID); err == nil {
		t.Fatal("cancelled execution resumed")
	}
	countFixture(t, db, wf.ID, 1)
}

func TestDurableLegacyAmbiguityAndScope(t *testing.T) {
	db, _, wf := durableFixture(t)
	id, err := db.InsertExecution(wf.ID, 1, "running", "event", `[{"step_number":1,"action":"synthetic","status":"pending"}]`)
	if err != nil {
		t.Fatal(err)
	}
	e := scopedFixture(t, db, 1, []string{"reviewer"}, func(context.Context, ActionConfig) (*ActionResult, error) {
		t.Error("legacy ambiguity dispatched")
		return nil, nil
	})
	if _, err = e.Resume(context.Background(), 1, id); err == nil {
		t.Fatal("legacy execution resumed without frozen policy")
	}
	if _, err = db.InsertExecution(wf.ID, 2, "running", "event", "[]"); err == nil {
		t.Fatal("cross tenant workflow attached")
	}
	if _, err = NewScopedEngine(db, 0, nil); err == nil {
		t.Fatal("empty tenant accepted")
	}
	if _, err = e.Execute(&Workflow{ID: wf.ID, TenantID: 2}, "event"); err == nil {
		t.Fatal("wrong tenant execute accepted")
	}
	if _, err = NewEngine(db).Resume(context.Background(), 1, id); err == nil {
		t.Fatal("unscoped resume accepted")
	}
}

func TestDurableModesAndFailurePolicy(t *testing.T) {
	for _, mode := range []string{"simulation", "missing", "stop", "continue", "skip", "nil result", "cancel", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			db, _, wf := durableFixture(t)
			wf.Steps[1].RequireApproval = false
			wf.Steps[0].OnFailure = "continue"
			wf.Steps[0].TimeoutSecs = 1
			var calls atomic.Int32
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			action := syntheticAction(func(ctx context.Context, _ ActionConfig) (*ActionResult, error) {
				n := calls.Add(1)
				if n == 1 {
					switch mode {
					case "stop", "continue", "skip":
						return nil, errors.New("synthetic failure")
					case "nil result":
						return nil, nil
					case "cancel":
						cancel()
						return &ActionResult{Output: "late synthetic success"}, nil
					case "timeout":
						<-ctx.Done()
						return &ActionResult{Output: "late synthetic success"}, nil
					}
				}
				return &ActionResult{Output: "synthetic only"}, nil
			})
			e := scopedFixture(t, db, 1, []string{"reviewer"}, action)
			if mode == "simulation" {
				e.SetRegistry(nil)
				for i := range wf.Steps {
					wf.Steps[i].Action = "notify"
				}
			}
			if mode == "missing" {
				e.SetRegistry(NewActionRegistry())
			}
			if mode == "stop" || mode == "skip" {
				wf.Steps[0].OnFailure = mode
			}
			x, err := e.ExecuteContext(ctx, wf, "event")
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "simulation":
				if calls.Load() != 0 || x.Steps[0].Frozen.Mode != "simulation" || x.Steps[0].Output != "notification simulated" {
					t.Fatal("simulation mislabeled")
				}
			case "missing":
				if calls.Load() != 0 || x.Status != "failed" || x.Steps[1].Status != "pending" {
					t.Fatal("missing executor did not fail closed")
				}
			case "stop":
				if calls.Load() != 1 || x.Status != "failed" {
					t.Fatal("stop policy ignored")
				}
			case "continue", "nil result":
				if calls.Load() != 3 || x.Steps[0].Status != "failed" || x.Status != "completed" {
					t.Fatal("continue policy ignored")
				}
			case "skip":
				if calls.Load() != 1 || x.Steps[1].Status != "skipped" || x.Status != "completed" {
					t.Fatal("skip policy ignored")
				}
			case "cancel", "timeout":
				if calls.Load() != 1 || x.Steps[0].Status != "interrupted" || x.Status != "failed" {
					t.Fatal("interruption advanced workflow")
				}
			}
			countFixture(t, db, wf.ID, 1)
		})
	}
}

func TestDurableFrozenModeAndEmptyApprovalPolicy(t *testing.T) {
	db, _, wf := durableFixture(t)
	wf.Steps = wf.Steps[1:2]
	wf.Steps[0].Action = "notify"
	simulated := scopedFixture(t, db, 1, []string{"reviewer"}, nil)
	x, err := simulated.Execute(wf, "event")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	configured := scopedFixture(t, db, 1, []string{"reviewer"}, func(context.Context, ActionConfig) (*ActionResult, error) {
		calls++
		return &ActionResult{Output: "synthetic dispatch"}, nil
	})
	reg := NewActionRegistry()
	reg.Register("notify", syntheticAction(func(context.Context, ActionConfig) (*ActionResult, error) {
		calls++
		return &ActionResult{Output: "synthetic dispatch"}, nil
	}))
	configured.SetRegistry(reg)
	if _, err = configured.ApproveStepScoped(context.Background(), 1, x.ID, 2, "reviewer"); err != nil {
		t.Fatal(err)
	}
	done, err := configured.Resume(context.Background(), 1, x.ID)
	if err != nil || done.Steps[0].Output != "notification simulated" || calls != 0 {
		t.Fatalf("simulation upgraded to dispatch: %v", err)
	}
	denied := scopedFixture(t, db, 1, nil, nil)
	x, err = denied.Execute(wf, "event")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = configured.ApproveStepScoped(context.Background(), 1, x.ID, 2, "reviewer"); err == nil {
		t.Fatal("empty frozen policy widened on restart")
	}
}

type synchronizedLoadStore struct {
	*store.DB
	arrived chan<- struct{}
	release <-chan struct{}
}

func (s *synchronizedLoadStore) GetExecutionScoped(id, tenant int64) (*store.ExecutionRow, error) {
	row, err := s.DB.GetExecutionScoped(id, tenant)
	s.arrived <- struct{}{}
	<-s.release
	return row, err
}
func TestDurableSimultaneousResumeSameSnapshot(t *testing.T) {
	db, path, wf := durableFixture(t)
	wf.Steps = wf.Steps[1:2]
	db2, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	var calls atomic.Int32
	action := syntheticAction(func(context.Context, ActionConfig) (*ActionResult, error) {
		calls.Add(1)
		return &ActionResult{Output: "synthetic only"}, nil
	})
	e := scopedFixture(t, db, 1, []string{"reviewer"}, action)
	x, err := e.Execute(wf, "event")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.ApproveStepScoped(context.Background(), 1, x.ID, 2, "reviewer"); err != nil {
		t.Fatal(err)
	}
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	results := make(chan error, 2)
	for _, handle := range []*store.DB{db, db2} {
		engine := scopedFixture(t, &synchronizedLoadStore{DB: handle, arrived: arrived, release: release}, 1, []string{"reviewer"}, action)
		go func() { _, err := engine.Resume(context.Background(), 1, x.ID); results <- err }()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			t.Fatal("load barrier not reached")
		}
	}
	close(release)
	wins := 0
	for i := 0; i < 2; i++ {
		if err := <-results; err == nil {
			wins++
		} else if !errors.Is(err, store.ErrWorkflowConflict) {
			t.Fatal(err)
		}
	}
	if wins != 1 || calls.Load() != 1 {
		t.Fatalf("winners=%d dispatches=%d", wins, calls.Load())
	}
	countFixture(t, db, wf.ID, 1)
}

func TestDurablePendingRestartFreezesAllStepsBeforeDispatch(t *testing.T) {
	db, _, wf := durableFixture(t)
	wf.Steps[1].RequireApproval = false
	fs := &faultDurableStore{DB: db, fail: func(_, after store.ExecutionRow) bool { return true }}
	var calls atomic.Int32
	action := syntheticAction(func(_ context.Context, cfg ActionConfig) (*ActionResult, error) {
		n := calls.Add(1)
		if n == 1 {
			wf.Steps[1].Config["value"] = "mutated by first action"
			wf.Steps[1].Action = "missing"
			wf.Steps[2].RequireApproval = true
		}
		if n == 2 && cfg.Config["value"] != "approved original" {
			t.Error("caller mutated future frozen action")
		}
		return &ActionResult{Output: "synthetic only"}, nil
	})
	e := scopedFixture(t, fs, 1, []string{"reviewer"}, action)
	if _, err := e.Execute(wf, "event"); err == nil {
		t.Fatal("claim failure hidden")
	}
	rows, err := db.ListExecutions(1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows: %v %v", rows, err)
	}
	e = scopedFixture(t, db, 1, []string{"reviewer"}, action)
	done, err := e.Resume(context.Background(), 1, rows[0].ID)
	if err != nil || done.Status != "completed" || calls.Load() != 3 {
		t.Fatalf("pending restart: %v %v", done, err)
	}
}
