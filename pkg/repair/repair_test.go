//go:build linux

package repair_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/repair"
	"github.com/saintzeroday/zds-core/store"
)

type evaluateFunc func(context.Context, model.RepairContract, map[string]string) ([]model.RepairCheck, error)

func (f evaluateFunc) Evaluate(ctx context.Context, c model.RepairContract, files map[string]string) ([]model.RepairCheck, error) {
	return f(ctx, c, files)
}

type proposeFunc func(context.Context, model.RepairContract, model.RepairRequest) (model.RepairProposal, error)

func (f proposeFunc) Propose(ctx context.Context, c model.RepairContract, r model.RepairRequest) (model.RepairProposal, error) {
	return f(ctx, c, r)
}
func contract() model.RepairContract {
	return model.RepairContract{Version: 1, ID: "repair-test", TenantID: 1, Objective: "Return the correct JSON value", Classification: "PUBLIC", BaseFiles: map[string]string{"main.py": "broken"}, AllowedPaths: []string{"main.py", "helper.py"}, Command: []string{"python3", "main.py"}, Cases: []model.RepairCase{{Name: "value", Input: json.RawMessage(`{}`), Expected: json.RawMessage(`{"ok":true}`)}}, MaxAttempts: 3, Deadline: time.Now().Add(5 * time.Minute), Image: "sha256:" + strings.Repeat("a", 64)}
}
func fixture(t *testing.T) (*repair.Engine, *store.DB, string) {
	t.Helper()
	name := filepath.Join(t.TempDir(), "core.db")
	db, err := store.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	e := &repair.Engine{Store: db, Evaluator: evaluateFunc(func(ctx context.Context, c model.RepairContract, files map[string]string) ([]model.RepairCheck, error) {
		actual := json.RawMessage(`{"ok":false}`)
		reason := "output_mismatch"
		passed := files["main.py"] == "fixed"
		if passed {
			actual = c.Cases[0].Expected
			reason = "matched"
		}
		return []model.RepairCheck{{Name: c.Cases[0].Name, Passed: passed, Actual: actual, Expected: c.Cases[0].Expected, Reason: reason}}, nil
	})}
	if _, err = e.Create(context.Background(), contract()); err != nil {
		t.Fatal(err)
	}
	return e, db, name
}
func pending(t *testing.T, e *repair.Engine) *model.RepairRun {
	t.Helper()
	ctx := context.Background()
	if _, err := e.Verify(ctx, 1, "repair-test"); err != nil {
		t.Fatal(err)
	}
	r, err := e.Next(ctx, 1, "repair-test")
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func proposal(r *model.RepairRun, content string) model.RepairProposal {
	return model.RepairProposal{BaseSHA256: repair.Hash(r.Candidate), Hypothesis: "repair the observed failure", Changes: []model.RepairChange{{Path: "main.py", Content: content}}, Lesson: "verify output; this lesson remains unvalidated"}
}

func TestRepairFeedbackRecoveryAndOriginal(t *testing.T) {
	e, _, dbPath := fixture(t)
	r := pending(t, e)
	if r.Attempts[0].Request.Feedback[0].Passed {
		t.Fatal("missing failure feedback")
	}
	if _, err := e.Submit(context.Background(), 1, r.Contract.ID, proposal(r, "fixed")); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	next := &repair.Engine{Store: reopened, Evaluator: e.Evaluator}
	r, err = next.Verify(context.Background(), 1, r.Contract.ID)
	if err != nil || r.Status != "awaiting_review" || len(r.Attempts) != 1 {
		t.Fatalf("result %v %v", r, err)
	}
	if r.Contract.BaseFiles["main.py"] != "broken" || r.Attempts[0].LessonStatus != "unvalidated" {
		t.Fatal("original or lesson policy changed")
	}
	diff := repair.Diff(r)
	if len(diff) != 1 || *diff[0].Before != "broken" || *diff[0].After != "fixed" {
		t.Fatalf("diff %+v", diff)
	}
}
func TestRepairProposalRejectsScopeAndStaleBase(t *testing.T) {
	e, _, _ := fixture(t)
	r := pending(t, e)
	for _, name := range []string{"../escape", ".git/config", ".zds-input.json", "tests.py", "main.py/child"} {
		t.Run(name, func(t *testing.T) {
			p := proposal(r, "fixed")
			p.Changes[0].Path = name
			if _, err := e.Submit(context.Background(), 1, r.Contract.ID, p); err == nil {
				t.Fatal("unsafe edit admitted")
			}
		})
	}
	p := proposal(r, "fixed")
	p.BaseSHA256 = strings.Repeat("0", 64)
	if _, err := e.Submit(context.Background(), 1, r.Contract.ID, p); err == nil {
		t.Fatal("stale proposal admitted")
	}
	r, err := e.Status(context.Background(), 1, r.Contract.ID)
	if err != nil || r.Status != "awaiting_proposal" || r.Candidate["main.py"] != "broken" {
		t.Fatal("rejection changed candidate")
	}
}
func TestRepairPauseReservedAttemptAndActiveEvaluator(t *testing.T) {
	e, _, _ := fixture(t)
	r := pending(t, e)
	ctx := context.Background()
	if err := e.Pause(ctx, 1, r.Contract.ID); err != nil {
		t.Fatal(err)
	}
	r, err := e.Next(ctx, 1, r.Contract.ID)
	if err != nil || r.Status != "paused" {
		t.Fatal(r, err)
	}
	if _, err = e.Resume(ctx, 1, r.Contract.ID); err != nil {
		t.Fatal(err)
	}
	r, err = e.Next(ctx, 1, r.Contract.ID)
	if err != nil || len(r.Attempts) != 1 {
		t.Fatal("pause consumed attempt")
	}
	if _, err = e.Submit(ctx, 1, r.Contract.ID, proposal(r, "fixed")); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	e.Evaluator = evaluateFunc(func(ctx context.Context, _ model.RepairContract, _ map[string]string) ([]model.RepairCheck, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	done := make(chan error, 1)
	go func() { _, err := e.Verify(ctx, 1, r.Contract.ID); done <- err }()
	<-entered
	if err = e.Pause(ctx, 1, r.Contract.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err == nil {
			t.Fatal("pause not propagated")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("active evaluator did not stop")
	}
	r, err = e.Status(ctx, 1, r.Contract.ID)
	if err != nil || r.Status != "paused" || r.Attempts[0].Proposal == nil {
		t.Fatal("paused proposal lost", err)
	}
}
func TestRepairConcurrentControllersAndTenantIsolation(t *testing.T) {
	e, db, name := fixture(t)
	pending(t, e)
	unlock, err := db.LockRepairRun(context.Background(), 1, "repair-test")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	other, err := store.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err = (&repair.Engine{Store: other}).Next(context.Background(), 1, "repair-test"); err == nil {
		t.Fatal("second controller admitted")
	}
	if _, err = e.Status(context.Background(), 2, "repair-test"); err == nil {
		t.Fatal("cross-tenant read admitted")
	}
}
func TestRepairStopsRepeatedFailureAndExhaustedBudget(t *testing.T) {
	e, _, _ := fixture(t)
	r := pending(t, e)
	ctx := context.Background()
	if _, err := e.Submit(ctx, 1, r.Contract.ID, proposal(r, "still broken")); err != nil {
		t.Fatal(err)
	}
	r, err := e.Verify(ctx, 1, r.Contract.ID)
	if err != nil || r.Status != "no_progress" {
		t.Fatal(r, err)
	}
	e2, _, _ := fixture(t)
	n := 0
	e2.Evaluator = evaluateFunc(func(_ context.Context, c model.RepairContract, _ map[string]string) ([]model.RepairCheck, error) {
		n++
		return []model.RepairCheck{{Name: "value", Actual: json.RawMessage(fmt.Sprintf(`{"wrong":%d}`, n)), Expected: c.Cases[0].Expected, Reason: "output_mismatch"}}, nil
	})
	r = pending(t, e2)
	for i := 0; i < 3; i++ {
		if _, err = e2.Submit(ctx, 1, r.Contract.ID, proposal(r, "wrong")); err != nil {
			t.Fatal(err)
		}
		r, err = e2.Verify(ctx, 1, r.Contract.ID)
		if err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			r, err = e2.Next(ctx, 1, r.Contract.ID)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if r.Status != "budget_exhausted" || len(r.Attempts) != 3 {
		t.Fatal("budget not enforced")
	}
	if _, err = e2.Resume(ctx, 1, r.Contract.ID); err == nil {
		t.Fatal("exhausted run resumed")
	}
}
func TestRepairRejectsForgedOrIncompleteVerification(t *testing.T) {
	for _, kind := range []string{"empty", "forged", "mutated_contract", "infrastructure"} {
		t.Run(kind, func(t *testing.T) {
			e, _, _ := fixture(t)
			e.Evaluator = evaluateFunc(func(_ context.Context, c model.RepairContract, _ map[string]string) ([]model.RepairCheck, error) {
				switch kind {
				case "empty":
					return nil, nil
				case "infrastructure":
					return nil, errors.New("isolation unavailable")
				case "mutated_contract":
					c.Cases[0].Expected = json.RawMessage(`false`)
				}
				return []model.RepairCheck{{Name: "value", Passed: true, Actual: json.RawMessage(`false`), Expected: c.Cases[0].Expected, Reason: "matched"}}, nil
			})
			r, err := e.Verify(context.Background(), 1, "repair-test")
			if err == nil || r.Status != "blocked" {
				t.Fatal("invalid verification accepted", r, err)
			}
		})
	}
}
func TestRepairRunUsesProposalFeedbackAndDoesNotReplayInFlightCall(t *testing.T) {
	e, db, _ := fixture(t)
	calls := 0
	p := proposeFunc(func(_ context.Context, c model.RepairContract, req model.RepairRequest) (model.RepairProposal, error) {
		calls++
		if req.Feedback[0].Passed {
			t.Fatal("missing feedback")
		}
		return model.RepairProposal{BaseSHA256: req.BaseSHA256, Hypothesis: "fix", Changes: []model.RepairChange{{Path: "main.py", Content: "fixed"}}}, nil
	})
	r, err := e.Run(context.Background(), 1, "repair-test", p)
	if err != nil || r.Status != "awaiting_review" || calls != 1 {
		t.Fatal(r, err, calls)
	}
	e2, _, _ := fixture(t)
	r = pending(t, e2)
	r.Status = "proposing"
	old := r.Revision
	r.Revision++
	if err = e2.Store.SaveRepairRun(context.Background(), r, old); err != nil {
		t.Fatal(err)
	}
	r, err = e2.Run(context.Background(), 1, "repair-test", p)
	if err != nil || r.Status != "proposing" || calls != 1 {
		t.Fatal("in-flight call replayed")
	}
	if _, err = e2.Resume(context.Background(), 1, "repair-test"); err != nil {
		t.Fatal(err)
	}
	_ = db
}

func TestRepairCrashHelper(t *testing.T) {
	name := os.Getenv("ZDS_REPAIR_CRASH_TEST_DB")
	if name == "" {
		t.Skip("subprocess fixture")
	}
	db, err := store.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	e := &repair.Engine{Store: db, Evaluator: evaluateFunc(func(context.Context, model.RepairContract, map[string]string) ([]model.RepairCheck, error) {
		os.Exit(91)
		return nil, nil
	})}
	_, err = e.Verify(context.Background(), 1, "repair-test")
	t.Fatal("helper did not crash", err)
}
func TestRepairRealProcessCrashResumesSameCandidate(t *testing.T) {
	e, _, name := fixture(t)
	r := pending(t, e)
	if _, err := e.Submit(context.Background(), 1, r.Contract.ID, proposal(r, "fixed")); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestRepairCrashHelper$")
	child.Env = append(os.Environ(), "ZDS_REPAIR_CRASH_TEST_DB="+name)
	err := child.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 91 {
		t.Fatalf("crash result %v", err)
	}
	r, err = e.Status(context.Background(), 1, r.Contract.ID)
	if err != nil || r.Status != "verifying" {
		t.Fatal("missing durable verification state", err)
	}
	r, err = e.Verify(context.Background(), 1, r.Contract.ID)
	if err != nil || r.Status != "awaiting_review" || len(r.Attempts) != 1 {
		t.Fatal("recovery failed", r, err)
	}
}
func TestRepairDiffIncludesAdditionsAndDeletions(t *testing.T) {
	files := map[string]string{"a": "old", "b": "remove"}
	p := model.RepairProposal{BaseSHA256: repair.Hash(files), Hypothesis: "change", Changes: []model.RepairChange{{Path: "a", Content: "new"}, {Path: "b", Delete: true}, {Path: "c", Content: "added"}}}
	candidate, err := repair.Apply(files, []string{"a", "b", "c"}, p)
	if err != nil {
		t.Fatal(err)
	}
	d := repair.Diff(&model.RepairRun{Contract: model.RepairContract{BaseFiles: files}, Candidate: candidate})
	if len(d) != 3 || d[1].After != nil || d[2].Before != nil {
		t.Fatalf("incomplete diff %+v", d)
	}
}
