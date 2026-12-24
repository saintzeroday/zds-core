package workflow

import (
	"testing"
	"time"
)

// mockStore implements the Store interface for testing.
type mockStore struct {
	executions map[int64]*mockExec
	nextID     int64
	runCounts  map[int64]int
}

type mockExec struct {
	status    string
	stepsJSON string
	errMsg    string
	completed *time.Time
}

func newMockStore() *mockStore {
	return &mockStore{
		executions: make(map[int64]*mockExec),
		runCounts:  make(map[int64]int),
	}
}

func (m *mockStore) InsertExecution(workflowID, tenantID int64, status, triggerEvent, stepsJSON string) (int64, error) {
	m.nextID++
	m.executions[m.nextID] = &mockExec{status: status, stepsJSON: stepsJSON}
	return m.nextID, nil
}

func (m *mockStore) UpdateExecution(id int64, status, stepsJSON, errMsg string, completedAt *time.Time) error {
	if e, ok := m.executions[id]; ok {
		e.status = status
		e.stepsJSON = stepsJSON
		e.errMsg = errMsg
		e.completed = completedAt
	}
	return nil
}

func (m *mockStore) IncrementWorkflowRunCount(id int64) error {
	m.runCounts[id]++
	return nil
}

func TestEngineExecuteSimple(t *testing.T) {
	ms := newMockStore()
	eng := NewEngine(ms)

	wf := &Workflow{
		ID:       1,
		TenantID: 1,
		Name:     "Test Workflow",
		Trigger:  "manual",
		Steps: []WorkflowStep{
			{StepNumber: 1, Name: "Notify", Action: "notify", Config: map[string]string{"channel": "test"}, OnFailure: "stop", TimeoutSecs: 30},
			{StepNumber: 2, Name: "Create ticket", Action: "create_ticket", Config: map[string]string{}, OnFailure: "stop", TimeoutSecs: 30},
		},
	}

	exec, err := eng.Execute(wf, "manual trigger")
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if exec.Status != "completed" {
		t.Errorf("Status = %q, want %q", exec.Status, "completed")
	}
	if exec.CompletedAt == nil {
		t.Error("CompletedAt = nil, want non-nil")
	}
	if len(exec.Steps) != 2 {
		t.Fatalf("Steps count = %d, want 2", len(exec.Steps))
	}
	for i, s := range exec.Steps {
		if s.Status != "completed" {
			t.Errorf("step %d Status = %q, want %q", i, s.Status, "completed")
		}
		if s.Output == "" {
			t.Errorf("step %d Output is empty", i)
		}
	}

	// Run count should have been incremented.
	if ms.runCounts[1] != 1 {
		t.Errorf("run count = %d, want 1", ms.runCounts[1])
	}
}

func TestEngineExecuteApprovalGate(t *testing.T) {
	ms := newMockStore()
	eng := NewEngine(ms)

	wf := &Workflow{
		ID:       2,
		TenantID: 1,
		Name:     "Approval Workflow",
		Trigger:  "manual",
		Steps: []WorkflowStep{
			{StepNumber: 1, Name: "Notify", Action: "notify", OnFailure: "stop"},
			{StepNumber: 2, Name: "Deploy", Action: "deploy_patch", RequireApproval: true, OnFailure: "stop"},
			{StepNumber: 3, Name: "Verify", Action: "run_scan", OnFailure: "stop"},
		},
	}

	exec, err := eng.Execute(wf, "test")
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if exec.Status != "paused" {
		t.Errorf("Status = %q, want %q", exec.Status, "paused")
	}
	// First step should be completed.
	if exec.Steps[0].Status != "completed" {
		t.Errorf("step 0 Status = %q, want %q", exec.Steps[0].Status, "completed")
	}
	// Second step should be awaiting approval.
	if exec.Steps[1].Status != "awaiting_approval" {
		t.Errorf("step 1 Status = %q, want %q", exec.Steps[1].Status, "awaiting_approval")
	}
	// Third step should still be pending.
	if exec.Steps[2].Status != "pending" {
		t.Errorf("step 2 Status = %q, want %q", exec.Steps[2].Status, "pending")
	}

	// Run count should NOT have been incremented (workflow is paused).
	if ms.runCounts[2] != 0 {
		t.Errorf("run count = %d, want 0", ms.runCounts[2])
	}
}

func TestEngineExecuteFailureStop(t *testing.T) {
	ms := newMockStore()
	eng := NewEngine(ms)

	wf := &Workflow{
		ID:       3,
		TenantID: 1,
		Name:     "Fail Workflow",
		Trigger:  "manual",
		Steps: []WorkflowStep{
			{StepNumber: 1, Name: "Bad action", Action: "nonexistent_action", OnFailure: "stop"},
			{StepNumber: 2, Name: "Should not run", Action: "notify", OnFailure: "stop"},
		},
	}

	exec, err := eng.Execute(wf, "test")
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if exec.Status != "failed" {
		t.Errorf("Status = %q, want %q", exec.Status, "failed")
	}
	if exec.Error == "" {
		t.Error("Error is empty, want error message")
	}
	if exec.Steps[0].Status != "failed" {
		t.Errorf("step 0 Status = %q, want %q", exec.Steps[0].Status, "failed")
	}
	// Second step should still be pending (never reached).
	if exec.Steps[1].Status != "pending" {
		t.Errorf("step 1 Status = %q, want %q", exec.Steps[1].Status, "pending")
	}
}

func TestEngineExecuteFailureContinue(t *testing.T) {
	ms := newMockStore()
	eng := NewEngine(ms)

	wf := &Workflow{
		ID:       4,
		TenantID: 1,
		Name:     "Continue on failure",
		Trigger:  "manual",
		Steps: []WorkflowStep{
			{StepNumber: 1, Name: "Bad action", Action: "nonexistent_action", OnFailure: "continue"},
			{StepNumber: 2, Name: "Should run", Action: "notify", OnFailure: "stop"},
		},
	}

	exec, err := eng.Execute(wf, "test")
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if exec.Status != "completed" {
		t.Errorf("Status = %q, want %q", exec.Status, "completed")
	}
	if exec.Steps[0].Status != "failed" {
		t.Errorf("step 0 Status = %q, want %q", exec.Steps[0].Status, "failed")
	}
	if exec.Steps[1].Status != "completed" {
		t.Errorf("step 1 Status = %q, want %q", exec.Steps[1].Status, "completed")
	}
}

func TestEngineExecuteFailureSkip(t *testing.T) {
	ms := newMockStore()
	eng := NewEngine(ms)

	wf := &Workflow{
		ID:       5,
		TenantID: 1,
		Name:     "Skip on failure",
		Trigger:  "manual",
		Steps: []WorkflowStep{
			{StepNumber: 1, Name: "Bad", Action: "nonexistent_action", OnFailure: "skip"},
			{StepNumber: 2, Name: "Skipped", Action: "notify", OnFailure: "stop"},
			{StepNumber: 3, Name: "Also skipped", Action: "notify", OnFailure: "stop"},
		},
	}

	exec, err := eng.Execute(wf, "test")
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if exec.Status != "completed" {
		t.Errorf("Status = %q, want %q", exec.Status, "completed")
	}
	if exec.Steps[0].Status != "failed" {
		t.Errorf("step 0 Status = %q, want %q", exec.Steps[0].Status, "failed")
	}
	if exec.Steps[1].Status != "skipped" {
		t.Errorf("step 1 Status = %q, want %q", exec.Steps[1].Status, "skipped")
	}
	if exec.Steps[2].Status != "skipped" {
		t.Errorf("step 2 Status = %q, want %q", exec.Steps[2].Status, "skipped")
	}
}

func TestEngineExecuteNilWorkflow(t *testing.T) {
	ms := newMockStore()
	eng := NewEngine(ms)

	_, err := eng.Execute(nil, "test")
	if err == nil {
		t.Error("Execute(nil) error = nil, want error")
	}
}

func TestEngineCancelExecution(t *testing.T) {
	ms := newMockStore()
	eng := NewEngine(ms)

	// Insert a mock execution first.
	id, _ := ms.InsertExecution(1, 1, "running", "test", "[]")

	if err := eng.CancelExecution(id); err == nil {
		t.Fatal("unscoped cancellation falsely succeeded")
	}
	if ms.executions[id].status != "running" || ms.executions[id].stepsJSON != "[]" {
		t.Fatal("unscoped cancellation changed history")
	}
}

func TestValidTrigger(t *testing.T) {
	tests := []struct {
		trigger string
		want    bool
	}{
		{"finding_created", true},
		{"severity_match", true},
		{"cve_match", true},
		{"agent_offline", true},
		{"cert_expiring", true},
		{"manual", true},
		{"tier0_change", true},
		{"", false},
		{"invalid", false},
	}
	for _, tt := range tests {
		t.Run(tt.trigger, func(t *testing.T) {
			if got := ValidTrigger(tt.trigger); got != tt.want {
				t.Errorf("ValidTrigger(%q) = %v, want %v", tt.trigger, got, tt.want)
			}
		})
	}
}

func TestValidAction(t *testing.T) {
	tests := []struct {
		action string
		want   bool
	}{
		{"deploy_patch", true},
		{"isolate_host", true},
		{"notify", true},
		{"create_ticket", true},
		{"run_scan", true},
		{"disable_account", true},
		{"webhook", true},
		{"", false},
		{"reboot", false},
	}
	for _, tt := range tests {
		t.Run(tt.action, func(t *testing.T) {
			if got := ValidAction(tt.action); got != tt.want {
				t.Errorf("ValidAction(%q) = %v, want %v", tt.action, got, tt.want)
			}
		})
	}
}

func TestDefaultTemplates(t *testing.T) {
	templates := DefaultTemplates()
	if len(templates) != 5 {
		t.Fatalf("DefaultTemplates() returned %d templates, want 5", len(templates))
	}

	for _, tmpl := range templates {
		t.Run(tmpl.Name, func(t *testing.T) {
			if tmpl.Name == "" {
				t.Error("template Name is empty")
			}
			if !ValidTrigger(tmpl.Trigger) {
				t.Errorf("template Trigger = %q, not a valid trigger", tmpl.Trigger)
			}
			if len(tmpl.Steps) == 0 {
				t.Error("template has no steps")
			}
			for i, s := range tmpl.Steps {
				if s.StepNumber != i+1 {
					t.Errorf("step %d StepNumber = %d, want %d", i, s.StepNumber, i+1)
				}
				if !ValidAction(s.Action) {
					t.Errorf("step %d Action = %q, not a valid action", s.StepNumber, s.Action)
				}
			}
		})
	}
}
