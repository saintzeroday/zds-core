package store

import "testing"

func TestInsertAndGetIncident(t *testing.T) {
	db := mustOpen(t)

	id, err := db.InsertIncident(1, "Ransomware detected", "Encrypted files on server-01", "critical", "ransomware")
	if err != nil {
		t.Fatalf("InsertIncident() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertIncident() returned id 0, want non-zero")
	}

	got, err := db.GetIncident(id, 1)
	if err != nil {
		t.Fatalf("GetIncident(%d) error = %v", id, err)
	}
	if got == nil {
		t.Fatalf("GetIncident(%d) = nil, want incident", id)
	}
	if got.Title != "Ransomware detected" {
		t.Errorf("Title = %q, want %q", got.Title, "Ransomware detected")
	}
	if got.Severity != "critical" {
		t.Errorf("Severity = %q, want %q", got.Severity, "critical")
	}
	if got.Status != "open" {
		t.Errorf("Status = %q, want %q", got.Status, "open")
	}
	if got.Category != "ransomware" {
		t.Errorf("Category = %q, want %q", got.Category, "ransomware")
	}
	if got.DetectedAt == nil {
		t.Error("DetectedAt = nil, want non-nil")
	}
}

func TestGetIncidentNotFound(t *testing.T) {
	db := mustOpen(t)

	got, err := db.GetIncident(999, 1)
	if err != nil {
		t.Fatalf("GetIncident(999) error = %v", err)
	}
	if got != nil {
		t.Errorf("GetIncident(999) = %+v, want nil", got)
	}
}

func TestListIncidents(t *testing.T) {
	db := mustOpen(t)

	_, err := db.InsertIncident(1, "Incident A", "", "high", "malware")
	if err != nil {
		t.Fatalf("InsertIncident() error = %v", err)
	}
	_, err = db.InsertIncident(1, "Incident B", "", "medium", "phishing")
	if err != nil {
		t.Fatalf("InsertIncident() error = %v", err)
	}

	all, err := db.ListIncidents(1)
	if err != nil {
		t.Fatalf("ListIncidents(1) error = %v", err)
	}
	if len(all) != 2 {
		t.Errorf("ListIncidents(1) returned %d, want 2", len(all))
	}

	// Different tenant should return empty.
	other, err := db.ListIncidents(999)
	if err != nil {
		t.Fatalf("ListIncidents(999) error = %v", err)
	}
	if len(other) != 0 {
		t.Errorf("ListIncidents(999) returned %d, want 0", len(other))
	}
}

func TestListIncidentsByStatus(t *testing.T) {
	db := mustOpen(t)

	id1, _ := db.InsertIncident(1, "Open incident", "", "high", "malware")
	id2, _ := db.InsertIncident(1, "Another incident", "", "medium", "other")

	// Transition one to investigating.
	if err := db.UpdateIncidentStatus(id2, 1, "investigating"); err != nil {
		t.Fatalf("UpdateIncidentStatus(%d) error = %v", id2, err)
	}
	_ = id1

	open, err := db.ListIncidentsByStatus(1, "open")
	if err != nil {
		t.Fatalf("ListIncidentsByStatus(1, open) error = %v", err)
	}
	if len(open) != 1 {
		t.Errorf("open incidents = %d, want 1", len(open))
	}

	investigating, err := db.ListIncidentsByStatus(1, "investigating")
	if err != nil {
		t.Fatalf("ListIncidentsByStatus(1, investigating) error = %v", err)
	}
	if len(investigating) != 1 {
		t.Errorf("investigating incidents = %d, want 1", len(investigating))
	}
}

func TestUpdateIncidentStatus(t *testing.T) {
	db := mustOpen(t)

	id, _ := db.InsertIncident(1, "Test incident", "", "high", "malware")

	// Transition through the lifecycle.
	transitions := []struct {
		status     string
		checkField string
	}{
		{"investigating", "acknowledged_at"},
		{"containing", "contained_at"},
		{"resolved", "resolved_at"},
		{"closed", "closed_at"},
	}

	for _, tr := range transitions {
		t.Run(tr.status, func(t *testing.T) {
			if err := db.UpdateIncidentStatus(id, 1, tr.status); err != nil {
				t.Fatalf("UpdateIncidentStatus(%d, %q) error = %v", id, tr.status, err)
			}
			got, err := db.GetIncident(id, 1)
			if err != nil {
				t.Fatalf("GetIncident(%d) error = %v", id, err)
			}
			if got.Status != tr.status {
				t.Errorf("Status = %q, want %q", got.Status, tr.status)
			}
		})
	}

	// Verify timestamps were set.
	got, _ := db.GetIncident(id, 1)
	if got.AcknowledgedAt == nil {
		t.Error("AcknowledgedAt = nil after investigating transition")
	}
	if got.ContainedAt == nil {
		t.Error("ContainedAt = nil after containing transition")
	}
	if got.ResolvedAt == nil {
		t.Error("ResolvedAt = nil after resolved transition")
	}
	if got.ClosedAt == nil {
		t.Error("ClosedAt = nil after closed transition")
	}
}

func TestAddIncidentFinding(t *testing.T) {
	db := mustOpen(t)

	id, _ := db.InsertIncident(1, "Test incident", "", "high", "malware")

	// Add findings.
	if err := db.AddIncidentFinding(id, 42); err != nil {
		t.Fatalf("AddIncidentFinding(%d, 42) error = %v", id, err)
	}
	if err := db.AddIncidentFinding(id, 99); err != nil {
		t.Fatalf("AddIncidentFinding(%d, 99) error = %v", id, err)
	}

	// Adding duplicate should be a no-op.
	if err := db.AddIncidentFinding(id, 42); err != nil {
		t.Fatalf("AddIncidentFinding(%d, 42) duplicate error = %v", id, err)
	}

	got, _ := db.GetIncident(id, 1)
	if got.FindingIDs != "[42,99]" {
		t.Errorf("FindingIDs = %q, want %q", got.FindingIDs, "[42,99]")
	}
}

func TestInsertAndListTimelineEntries(t *testing.T) {
	db := mustOpen(t)

	incID, _ := db.InsertIncident(1, "Test incident", "", "high", "malware")

	id1, err := db.InsertTimelineEntry(incID, "analyst@co.com", "status_change", "Moved to investigating")
	if err != nil {
		t.Fatalf("InsertTimelineEntry() error = %v", err)
	}
	if id1 == 0 {
		t.Error("InsertTimelineEntry() returned id 0, want non-zero")
	}

	_, err = db.InsertTimelineEntry(incID, "admin@co.com", "note", "Confirmed ransomware variant")
	if err != nil {
		t.Fatalf("InsertTimelineEntry() error = %v", err)
	}

	entries, err := db.ListTimelineEntries(incID)
	if err != nil {
		t.Fatalf("ListTimelineEntries(%d) error = %v", incID, err)
	}
	if len(entries) != 2 {
		t.Fatalf("ListTimelineEntries returned %d entries, want 2", len(entries))
	}
	if entries[0].Actor != "analyst@co.com" {
		t.Errorf("first entry Actor = %q, want %q", entries[0].Actor, "analyst@co.com")
	}
	if entries[1].Action != "note" {
		t.Errorf("second entry Action = %q, want %q", entries[1].Action, "note")
	}

	// Empty incident should return no entries.
	empty, err := db.ListTimelineEntries(999)
	if err != nil {
		t.Fatalf("ListTimelineEntries(999) error = %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("ListTimelineEntries(999) returned %d, want 0", len(empty))
	}
}
