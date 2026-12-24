package store

import (
	"testing"
	"time"
)

func TestScenarioCRUD(t *testing.T) {
	db := mustOpen(t)

	id, err := db.InsertScenario(1, "Ransomware Test", "A ransomware scenario", "ransomware",
		"intermediate", 120, "", `["test detection"]`, true)
	if err != nil {
		t.Fatalf("InsertScenario() error = %v", err)
	}

	scenario, err := db.GetScenario(id, 1)
	if err != nil {
		t.Fatalf("GetScenario(%d) error = %v", id, err)
	}
	if scenario.Title != "Ransomware Test" {
		t.Errorf("Title = %q, want %q", scenario.Title, "Ransomware Test")
	}
	if !scenario.IsTemplate {
		t.Error("IsTemplate = false, want true")
	}
	if scenario.DurationMinutes != 120 {
		t.Errorf("DurationMinutes = %d, want 120", scenario.DurationMinutes)
	}

	scenarios, err := db.ListScenarios(1)
	if err != nil {
		t.Fatalf("ListScenarios() error = %v", err)
	}
	if len(scenarios) != 1 {
		t.Errorf("ListScenarios() returned %d, want 1", len(scenarios))
	}
}

func TestInjectCRUD(t *testing.T) {
	db := mustOpen(t)

	scenarioID, _ := db.InsertScenario(1, "Test", "desc", "ransomware", "beginner", 60, "", "[]", false)

	id1, err := db.InsertInject(scenarioID, 1, "First Inject", "Something happens",
		0, "detection", `["Who do you call?"]`, `["Call SOC"]`)
	if err != nil {
		t.Fatalf("InsertInject() error = %v", err)
	}
	if id1 == 0 {
		t.Fatal("InsertInject() returned id 0")
	}

	_, _ = db.InsertInject(scenarioID, 2, "Second Inject", "Things get worse",
		15, "containment", `["What now?"]`, `["Isolate"]`)

	injects, err := db.ListInjects(scenarioID)
	if err != nil {
		t.Fatalf("ListInjects() error = %v", err)
	}
	if len(injects) != 2 {
		t.Errorf("ListInjects() returned %d, want 2", len(injects))
	}
	if injects[0].InjectNumber != 1 {
		t.Errorf("first inject number = %d, want 1", injects[0].InjectNumber)
	}
	if injects[1].InjectNumber != 2 {
		t.Errorf("second inject number = %d, want 2", injects[1].InjectNumber)
	}
}

func TestExerciseCRUD(t *testing.T) {
	db := mustOpen(t)

	scenarioID, _ := db.InsertScenario(1, "Test", "desc", "ransomware", "beginner", 60, "", "[]", true)

	scheduled := time.Now().Add(24 * time.Hour)
	exID, err := db.InsertTabletopExercise(1, scenarioID, 0, "Q1 Tabletop",
		"Admin", `["Alice","Bob"]`, &scheduled)
	if err != nil {
		t.Fatalf("InsertTabletopExercise() error = %v", err)
	}

	ex, err := db.GetTabletopExercise(exID, 1)
	if err != nil {
		t.Fatalf("GetTabletopExercise(%d) error = %v", exID, err)
	}
	if ex.Title != "Q1 Tabletop" {
		t.Errorf("Title = %q, want %q", ex.Title, "Q1 Tabletop")
	}
	if ex.Status != "scheduled" {
		t.Errorf("Status = %q, want %q", ex.Status, "scheduled")
	}

	// Start exercise
	if err := db.UpdateTabletopExerciseStatus(exID, 1, "in_progress"); err != nil {
		t.Fatalf("UpdateTabletopExerciseStatus() error = %v", err)
	}
	ex, _ = db.GetTabletopExercise(exID, 1)
	if ex.Status != "in_progress" {
		t.Errorf("Status after start = %q, want %q", ex.Status, "in_progress")
	}
	if ex.StartedAt == nil {
		t.Error("StartedAt should be set after starting")
	}

	// Advance inject
	if err := db.UpdateTabletopExerciseInject(exID, 1, 1); err != nil {
		t.Fatalf("UpdateTabletopExerciseInject() error = %v", err)
	}
	ex, _ = db.GetTabletopExercise(exID, 1)
	if ex.CurrentInject != 1 {
		t.Errorf("CurrentInject = %d, want 1", ex.CurrentInject)
	}

	// Complete
	if err := db.UpdateTabletopExerciseStatus(exID, 1, "completed"); err != nil {
		t.Fatalf("UpdateTabletopExerciseStatus() error = %v", err)
	}
	ex, _ = db.GetTabletopExercise(exID, 1)
	if ex.CompletedAt == nil {
		t.Error("CompletedAt should be set after completing")
	}

	// Set score
	if err := db.UpdateTabletopExerciseScore(exID, 1, 75); err != nil {
		t.Fatalf("UpdateTabletopExerciseScore() error = %v", err)
	}
	ex, _ = db.GetTabletopExercise(exID, 1)
	if ex.OverallScore != 75 {
		t.Errorf("OverallScore = %d, want 75", ex.OverallScore)
	}

	// List
	exercises, err := db.ListTabletopExercises(1)
	if err != nil {
		t.Fatalf("ListTabletopExercises() error = %v", err)
	}
	if len(exercises) != 1 {
		t.Errorf("ListTabletopExercises() returned %d, want 1", len(exercises))
	}
}

func TestResponseCRUD(t *testing.T) {
	db := mustOpen(t)

	scenarioID, _ := db.InsertScenario(1, "Test", "desc", "ransomware", "beginner", 60, "", "[]", true)
	injectID, _ := db.InsertInject(scenarioID, 1, "Inject 1", "desc", 0, "detection", "[]", "[]")
	exID, _ := db.InsertTabletopExercise(1, scenarioID, 0, "Test Ex", "admin", "[]", nil)

	respID, err := db.InsertTabletopResponse(exID, injectID, "We called the SOC",
		`["called SOC","isolated host"]`, 8, "Quick response", "No evidence collection")
	if err != nil {
		t.Fatalf("InsertTabletopResponse() error = %v", err)
	}
	if respID == 0 {
		t.Fatal("InsertTabletopResponse() returned id 0")
	}

	responses, err := db.ListTabletopResponses(exID)
	if err != nil {
		t.Fatalf("ListTabletopResponses() error = %v", err)
	}
	if len(responses) != 1 {
		t.Errorf("ListTabletopResponses() returned %d, want 1", len(responses))
	}
	if responses[0].Score != 8 {
		t.Errorf("Score = %d, want 8", responses[0].Score)
	}
}

func TestTabletopFindingCRUD(t *testing.T) {
	db := mustOpen(t)

	scenarioID, _ := db.InsertScenario(1, "Test", "desc", "ransomware", "beginner", 60, "", "[]", true)
	exID, _ := db.InsertTabletopExercise(1, scenarioID, 0, "Test Ex", "admin", "[]", nil)

	findingID, err := db.InsertTabletopFinding(exID, "gap", "No evidence collection procedure", "high", "John", "2026-04-01")
	if err != nil {
		t.Fatalf("InsertTabletopFinding() error = %v", err)
	}
	if findingID == 0 {
		t.Fatal("InsertTabletopFinding() returned id 0")
	}

	findings, err := db.ListTabletopFindings(exID)
	if err != nil {
		t.Fatalf("ListTabletopFindings() error = %v", err)
	}
	if len(findings) != 1 {
		t.Errorf("ListTabletopFindings() returned %d, want 1", len(findings))
	}
	if findings[0].Category != "gap" {
		t.Errorf("Category = %q, want %q", findings[0].Category, "gap")
	}
	if findings[0].Priority != "high" {
		t.Errorf("Priority = %q, want %q", findings[0].Priority, "high")
	}

	// Resolve
	if err := db.UpdateTabletopFindingStatus(findingID, "resolved"); err != nil {
		t.Fatalf("UpdateTabletopFindingStatus() error = %v", err)
	}
	findings, _ = db.ListTabletopFindings(exID)
	if findings[0].Status != "resolved" {
		t.Errorf("Status after resolve = %q, want %q", findings[0].Status, "resolved")
	}
	if findings[0].ResolvedAt == nil {
		t.Error("ResolvedAt should be set after resolving")
	}
}
