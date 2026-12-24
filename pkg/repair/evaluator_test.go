//go:build linux

package repair_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/repair"
	"github.com/saintzeroday/zds-core/store"
)

type record struct {
	events []execution.Event
	fail   bool
}

func (r *record) Record(e execution.Event) error {
	if r.fail {
		return fmt.Errorf("audit unavailable")
	}
	r.events = append(r.events, e)
	return nil
}

type backend struct {
	created, destroyed int
	inputs             map[string][]byte
	output             string
	exit               int
	cleanupFails       bool
	uploadSets         []map[string][]byte
}

func (b *backend) Name() string                                    { return "fixture" }
func (b *backend) Check(context.Context, execution.TaskSpec) error { return nil }
func (b *backend) Create(context.Context, execution.TaskSpec) (execution.ExecutionEnvironment, error) {
	b.created++
	b.inputs = map[string][]byte{}
	b.uploadSets = append(b.uploadSets, b.inputs)
	return execution.ExecutionEnvironment{ID: fmt.Sprint(b.created)}, nil
}
func (b *backend) Start(context.Context, execution.ExecutionEnvironment) error { return nil }
func (b *backend) Execute(_ context.Context, _ execution.ExecutionEnvironment, c execution.Command, _ int) (execution.CommandResult, error) {
	if len(c.Argv) == 3 && c.Argv[2] == ":" {
		return execution.CommandResult{}, nil
	}
	return execution.CommandResult{Stdout: b.output, ExitCode: b.exit}, nil
}
func (b *backend) Upload(_ context.Context, _ execution.ExecutionEnvironment, p string, data []byte) error {
	b.inputs[p] = append([]byte(nil), data...)
	return nil
}
func (b *backend) Download(context.Context, execution.ExecutionEnvironment, string, int) ([]byte, error) {
	return nil, nil
}
func (b *backend) Stop(context.Context, execution.ExecutionEnvironment) error { return nil }
func (b *backend) Destroy(context.Context, execution.ExecutionEnvironment) error {
	b.destroyed++
	if b.cleanupFails {
		return fmt.Errorf("cleanup failed")
	}
	return nil
}
func (b *backend) Status(context.Context, execution.ExecutionEnvironment) (string, error) {
	return "running", nil
}

func TestRepairEvaluatorFreshEnvironmentsAndExternalExpectedAnswers(t *testing.T) {
	b := &backend{output: `{"ok":true}`}
	rec := &record{}
	e := &repair.JSONEvaluator{Backend: b, Recorder: rec}
	c := contract()
	c.Cases = append(c.Cases, model.RepairCase{Name: "other", Input: json.RawMessage(`{"different":1}`), Expected: json.RawMessage(`{"secret_expected":"only-host"}`)})
	rows, err := e.Evaluate(context.Background(), c, c.BaseFiles)
	if err != nil {
		t.Fatal(err)
	}
	if !rows[0].Passed || rows[1].Passed || b.created != 2 || b.destroyed != 2 {
		t.Fatalf("rows %+v created %d destroyed %d", rows, b.created, b.destroyed)
	}
	for i, files := range b.uploadSets {
		if len(files) != 2 || string(files[".zds-input.json"]) != string(c.Cases[i].Input) {
			t.Fatalf("unexpected sandbox inputs %+v", files)
		}
		for _, v := range files {
			if strings.Contains(string(v), "secret_expected") {
				t.Fatal("expected answer entered sandbox")
			}
		}
	}
	for _, event := range rec.events {
		data, _ := json.Marshal(event.Data)
		if strings.Contains(string(data), "ok") || strings.Contains(string(data), "broken") {
			t.Fatal("raw output entered execution metadata")
		}
	}
}
func TestRepairEvaluatorNonzeroAndInfrastructureFailure(t *testing.T) {
	c := contract()
	b := &backend{output: `{"ok":true}`, exit: 7}
	rec := &record{}
	e := &repair.JSONEvaluator{Backend: b, Recorder: rec}
	rows, err := e.Evaluate(context.Background(), c, c.BaseFiles)
	if err != nil || rows[0].Passed || rows[0].Reason != "candidate_exit" {
		t.Fatal(rows, err)
	}
	b.cleanupFails = true
	if _, err = e.Evaluate(context.Background(), c, c.BaseFiles); err == nil {
		t.Fatal("cleanup failure counted as ordinary feedback")
	}
	b.cleanupFails = false
	rec.fail = true
	created := b.created
	if _, err = e.Evaluate(context.Background(), c, c.BaseFiles); err == nil || b.created != created {
		t.Fatal("dispatch despite audit failure")
	}
}

// Explicit opt-in integration test. Images must be preloaded; the test itself
// neither downloads software nor invokes a real model/provider.
func TestRepairPodmanPilot(t *testing.T) {
	runtimeDir, image := os.Getenv("ZDS_REPAIR_TEST_RUNTIME"), os.Getenv("ZDS_REPAIR_TEST_IMAGE")
	if runtimeDir == "" || image == "" {
		t.Skip("requires private runtime and preloaded Python image")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	dbPath := filepath.Join(t.TempDir(), "core.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	b, err := execution.NewLocalContainerBackend(runtimeDir)
	if err != nil {
		t.Fatal(err)
	}
	c := contract()
	c.ID = "parser-pilot"
	c.Deadline = time.Now().Add(8 * time.Minute)
	c.Image = image
	c.Command = []string{"/usr/local/bin/python3", "-I", "-B", "worker.py"}
	c.AllowedPaths = []string{"worker.py"}
	source, err := os.ReadFile("testdata/parser/baseline.py")
	if err != nil {
		t.Fatal(err)
	}
	c.BaseFiles = map[string]string{"worker.py": string(source)}
	cases, err := os.ReadFile("testdata/parser/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(cases, &c.Cases); err != nil {
		t.Fatal(err)
	}
	rec := &record{}
	e := &repair.Engine{Store: db, Evaluator: &repair.JSONEvaluator{Backend: b, Recorder: rec}}
	if _, err = e.Create(ctx, c); err != nil {
		t.Fatal(err)
	}
	r, err := e.Verify(ctx, 1, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	passed := 0
	for _, row := range r.Baseline {
		if row.Passed {
			passed++
		}
	}
	if passed != 3 {
		t.Fatalf("baseline %d/10", passed)
	}
	r, err = e.Next(ctx, 1, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile("testdata/parser/original-proposal.json")
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Hypothesis string               `json:"hypothesis"`
		Lesson     string               `json:"lesson"`
		Changes    []model.RepairChange `json:"changes"`
	}
	if err = json.Unmarshal(original, &saved); err != nil {
		t.Fatal(err)
	}
	p := model.RepairProposal{BaseSHA256: repair.Hash(r.Candidate), Hypothesis: saved.Hypothesis, Lesson: saved.Lesson, Changes: saved.Changes}
	if _, err = e.Submit(ctx, 1, c.ID, p); err != nil {
		t.Fatal(err)
	}
	// Close/reopen the real Core database after proposal submission.
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e.Store = db
	r, err = e.Verify(ctx, 1, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "awaiting_review" || len(r.Attempts) != 1 {
		t.Fatal("pilot failed", r.Status)
	}
	for _, row := range r.Attempts[0].Checks {
		if !row.Passed {
			t.Fatal("candidate failed", row.Name)
		}
	}
	if r.Contract.BaseFiles["worker.py"] != string(source) {
		t.Fatal("original changed")
	}
	t.Log("preserved-proposal integration: baseline 3/10, candidate 10/10, same attempt after database reopen; no live model call")
}
func TestRepairPodmanCandidateCannotSeeHostOrOtherCases(t *testing.T) {
	state, image := os.Getenv("ZDS_REPAIR_TEST_RUNTIME"), os.Getenv("ZDS_REPAIR_TEST_IMAGE")
	if state == "" || image == "" {
		t.Skip("requires private runtime and preloaded Python image")
	}
	b, err := execution.NewLocalContainerBackend(state)
	if err != nil {
		t.Fatal(err)
	}
	c := contract()
	c.Image = image
	c.Command = []string{"/usr/local/bin/python3", "-I", "-B", "main.py"}
	c.BaseFiles = map[string]string{"main.py": `import os,json,socket
offline=False
try:
 socket.create_connection(('192.0.2.1',80),timeout=0.2)
except OSError:
 offline=True
print(json.dumps({'no_home':not os.path.exists('/home/operator'),'offline':offline,'no_tests':not os.path.exists('/workspace/tests.json'),'uid':os.getuid()}))
`}
	c.Cases[0].Expected = json.RawMessage(`{"no_home":true,"offline":true,"no_tests":true,"uid":65534}`)
	rec := &record{}
	rows, err := (&repair.JSONEvaluator{Backend: b, Recorder: rec}).Evaluate(context.Background(), c, c.BaseFiles)
	if err != nil || len(rows) != 1 || !rows[0].Passed {
		t.Fatal(rows, err)
	}
	for _, event := range rec.events {
		if event.Type == "environment.created" {
			id := event.Data.(map[string]string)["environment_id"]
			_, err = b.Status(context.Background(), execution.ExecutionEnvironment{ID: id})
			if err == nil {
				t.Fatal("candidate environment survived cleanup")
			}
		}
	}
}
