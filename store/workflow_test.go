package store

import (
	"testing"
	"time"
)

func TestInsertAndGetWorkflow(t *testing.T) {
	db := mustOpen(t)

	id, err := db.InsertWorkflow(1, "Critical Response", "Auto-respond to critical findings",
		"severity_match", `{"severity":"critical"}`, `[{"step_number":1,"name":"Notify","action":"notify"}]`)
	if err != nil {
		t.Fatalf("InsertWorkflow() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertWorkflow() returned id 0, want non-zero")
	}

	got, err := db.GetWorkflow(id, 1)
	if err != nil {
		t.Fatalf("GetWorkflow(%d) error = %v", id, err)
	}
	if got == nil {
		t.Fatalf("GetWorkflow(%d) = nil, want workflow", id)
	}
	if got.Name != "Critical Response" {
		t.Errorf("Name = %q, want %q", got.Name, "Critical Response")
	}
	if got.TriggerType != "severity_match" {
		t.Errorf("TriggerType = %q, want %q", got.TriggerType, "severity_match")
	}
	if !got.Enabled {
		t.Error("Enabled = false, want true (default)")
	}
	if got.RunCount != 0 {
		t.Errorf("RunCount = %d, want 0", got.RunCount)
	}
}

func TestGetWorkflowNotFound(t *testing.T) {
	db := mustOpen(t)

	got, err := db.GetWorkflow(999, 1)
	if err != nil {
		t.Fatalf("GetWorkflow(999) error = %v", err)
	}
	if got != nil {
		t.Errorf("GetWorkflow(999) = %+v, want nil", got)
	}
}

func TestListWorkflows(t *testing.T) {
	db := mustOpen(t)

	_, _ = db.InsertWorkflow(1, "Workflow A", "", "manual", "{}", "[]")
	_, _ = db.InsertWorkflow(1, "Workflow B", "", "finding_created", "{}", "[]")

	all, err := db.ListWorkflows(1)
	if err != nil {
		t.Fatalf("ListWorkflows(1) error = %v", err)
	}
	if len(all) != 2 {
		t.Errorf("ListWorkflows(1) returned %d, want 2", len(all))
	}

	// Different tenant.
	other, err := db.ListWorkflows(999)
	if err != nil {
		t.Fatalf("ListWorkflows(999) error = %v", err)
	}
	if len(other) != 0 {
		t.Errorf("ListWorkflows(999) returned %d, want 0", len(other))
	}
}

func TestListEnabledWorkflows(t *testing.T) {
	db := mustOpen(t)

	id1, _ := db.InsertWorkflow(1, "Enabled", "", "manual", "{}", "[]")
	id2, _ := db.InsertWorkflow(1, "Disabled", "", "manual", "{}", "[]")
	_ = id1

	// Disable one.
	if err := db.UpdateWorkflowEnabled(id2, 1, false); err != nil {
		t.Fatalf("UpdateWorkflowEnabled() error = %v", err)
	}

	enabled, err := db.ListEnabledWorkflows(1)
	if err != nil {
		t.Fatalf("ListEnabledWorkflows(1) error = %v", err)
	}
	if len(enabled) != 1 {
		t.Errorf("ListEnabledWorkflows(1) returned %d, want 1", len(enabled))
	}
	if enabled[0].Name != "Enabled" {
		t.Errorf("enabled workflow Name = %q, want %q", enabled[0].Name, "Enabled")
	}
}

func TestUpdateWorkflowEnabled(t *testing.T) {
	db := mustOpen(t)

	id, _ := db.InsertWorkflow(1, "Toggle", "", "manual", "{}", "[]")

	// Should start enabled.
	got, _ := db.GetWorkflow(id, 1)
	if !got.Enabled {
		t.Error("initial Enabled = false, want true")
	}

	// Disable.
	if err := db.UpdateWorkflowEnabled(id, 1, false); err != nil {
		t.Fatalf("UpdateWorkflowEnabled(false) error = %v", err)
	}
	got, _ = db.GetWorkflow(id, 1)
	if got.Enabled {
		t.Error("Enabled = true after disable, want false")
	}

	// Re-enable.
	if err := db.UpdateWorkflowEnabled(id, 1, true); err != nil {
		t.Fatalf("UpdateWorkflowEnabled(true) error = %v", err)
	}
	got, _ = db.GetWorkflow(id, 1)
	if !got.Enabled {
		t.Error("Enabled = false after re-enable, want true")
	}
}

func TestIncrementWorkflowRunCount(t *testing.T) {
	db := mustOpen(t)

	id, _ := db.InsertWorkflow(1, "Counter", "", "manual", "{}", "[]")

	for i := 0; i < 3; i++ {
		if err := db.IncrementWorkflowRunCount(id); err != nil {
			t.Fatalf("IncrementWorkflowRunCount() iteration %d error = %v", i, err)
		}
	}

	got, _ := db.GetWorkflow(id, 1)
	if got.RunCount != 3 {
		t.Errorf("RunCount = %d, want 3", got.RunCount)
	}
}

func TestInsertAndGetExecution(t *testing.T) {
	db := mustOpen(t)

	// Need a workflow first for the FK.
	wfID, _ := db.InsertWorkflow(1, "WF", "", "manual", "{}", "[]")

	execID, err := db.InsertExecution(wfID, 1, "running", "manual trigger", `[{"step_number":1}]`)
	if err != nil {
		t.Fatalf("InsertExecution() error = %v", err)
	}
	if execID == 0 {
		t.Error("InsertExecution() returned id 0, want non-zero")
	}

	got, err := db.GetExecution(execID)
	if err != nil {
		t.Fatalf("GetExecution(%d) error = %v", execID, err)
	}
	if got == nil {
		t.Fatalf("GetExecution(%d) = nil, want execution", execID)
	}
	if got.Status != "running" {
		t.Errorf("Status = %q, want %q", got.Status, "running")
	}
	if got.TriggerEvent != "manual trigger" {
		t.Errorf("TriggerEvent = %q, want %q", got.TriggerEvent, "manual trigger")
	}
	if got.WorkflowID != wfID {
		t.Errorf("WorkflowID = %d, want %d", got.WorkflowID, wfID)
	}
}

func TestGetExecutionNotFound(t *testing.T) {
	db := mustOpen(t)

	got, err := db.GetExecution(999)
	if err != nil {
		t.Fatalf("GetExecution(999) error = %v", err)
	}
	if got != nil {
		t.Errorf("GetExecution(999) = %+v, want nil", got)
	}
}

func TestUpdateExecution(t *testing.T) {
	db := mustOpen(t)

	wfID, _ := db.InsertWorkflow(1, "WF", "", "manual", "{}", "[]")
	execID, _ := db.InsertExecution(wfID, 1, "running", "test", "[]")

	now := time.Now()
	if err := db.UpdateExecution(execID, "completed", `[{"status":"completed"}]`, "", &now); err != nil {
		t.Fatalf("UpdateExecution() error = %v", err)
	}

	got, _ := db.GetExecution(execID)
	if got.Status != "completed" {
		t.Errorf("Status = %q, want %q", got.Status, "completed")
	}
	if got.CompletedAt == nil {
		t.Error("CompletedAt = nil, want non-nil")
	}
}

func TestListExecutions(t *testing.T) {
	db := mustOpen(t)

	wfID, _ := db.InsertWorkflow(1, "WF", "", "manual", "{}", "[]")
	_, _ = db.InsertExecution(wfID, 1, "running", "test1", "[]")
	_, _ = db.InsertExecution(wfID, 1, "completed", "test2", "[]")

	all, err := db.ListExecutions(1)
	if err != nil {
		t.Fatalf("ListExecutions(1) error = %v", err)
	}
	if len(all) != 2 {
		t.Errorf("ListExecutions(1) returned %d, want 2", len(all))
	}

	// Different tenant.
	other, err := db.ListExecutions(999)
	if err != nil {
		t.Fatalf("ListExecutions(999) error = %v", err)
	}
	if len(other) != 0 {
		t.Errorf("ListExecutions(999) returned %d, want 0", len(other))
	}
}
