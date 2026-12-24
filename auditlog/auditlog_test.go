package auditlog

import (
	"testing"

	"github.com/saintzeroday/zds-core/store"
)

func mustOpenDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open(:memory:) failed: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestLoggerRecord(t *testing.T) {
	db := mustOpenDB(t)
	logger := NewLogger(db)

	id, err := logger.Record(1, ActionAuthLogin, "user-1", "alice", "user logged in")
	if err != nil {
		t.Fatalf("Record() error = %v", err)
	}
	if id == 0 {
		t.Error("Record() returned id 0, want non-zero")
	}

	// Verify it was persisted.
	events, err := db.ListAuditEvents(1, 0)
	if err != nil {
		t.Fatalf("ListAuditEvents() error = %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("ListAuditEvents() returned %d events, want 1", len(events))
	}
	if events[0].Action != string(ActionAuthLogin) {
		t.Errorf("event action = %q, want %q", events[0].Action, ActionAuthLogin)
	}
	if events[0].UserID != "user-1" {
		t.Errorf("event user_id = %q, want %q", events[0].UserID, "user-1")
	}
	if !events[0].Success {
		t.Error("event success = false, want true")
	}
}

func TestLoggerRecordFull(t *testing.T) {
	db := mustOpenDB(t)
	logger := NewLogger(db)

	evt := &AuditEvent{
		TenantID:   1,
		Action:     ActionDataExport,
		UserID:     "user-2",
		Username:   "bob",
		IPAddress:  "10.0.0.5",
		Resource:   "report",
		ResourceID: "r-42",
		Detail:     "exported compliance report",
		Success:    true,
		Metadata:   map[string]string{"format": "pdf", "pages": "12"},
	}

	id, err := logger.RecordFull(evt)
	if err != nil {
		t.Fatalf("RecordFull() error = %v", err)
	}
	if id == 0 {
		t.Error("RecordFull() returned id 0, want non-zero")
	}

	events, err := db.ListAuditEvents(1, 0)
	if err != nil {
		t.Fatalf("ListAuditEvents() error = %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("ListAuditEvents() returned %d events, want 1", len(events))
	}

	e := events[0]
	if e.Action != string(ActionDataExport) {
		t.Errorf("event action = %q, want %q", e.Action, ActionDataExport)
	}
	if e.IPAddress != "10.0.0.5" {
		t.Errorf("event ip_address = %q, want %q", e.IPAddress, "10.0.0.5")
	}
	if e.Resource != "report" {
		t.Errorf("event resource = %q, want %q", e.Resource, "report")
	}
	if e.Metadata == "{}" {
		t.Error("event metadata = {}, want non-empty JSON")
	}

	// RecordFull with nil metadata should default to "{}".
	evt2 := &AuditEvent{
		TenantID: 1,
		Action:   ActionAuthLogout,
		UserID:   "user-2",
		Username: "bob",
		Detail:   "logged out",
		Success:  true,
	}
	id2, err := logger.RecordFull(evt2)
	if err != nil {
		t.Fatalf("RecordFull(nil metadata) error = %v", err)
	}
	if id2 <= id {
		t.Errorf("RecordFull() second id = %d, want > %d", id2, id)
	}
}

func TestLoggerSummary(t *testing.T) {
	db := mustOpenDB(t)
	logger := NewLogger(db)

	// Insert mixed events.
	_, _ = logger.Record(1, ActionAuthLogin, "user-1", "alice", "login ok")
	_, _ = logger.RecordFull(&AuditEvent{
		TenantID: 1,
		Action:   ActionAuthLoginFailed,
		UserID:   "user-2",
		Username: "bob",
		Detail:   "bad password",
		Success:  false,
	})
	_, _ = logger.Record(1, ActionDataAccess, "user-1", "alice", "viewed dashboard")

	summary, err := logger.Summary(1)
	if err != nil {
		t.Fatalf("Summary() error = %v", err)
	}
	if summary.TotalEvents != 3 {
		t.Errorf("Summary().TotalEvents = %d, want 3", summary.TotalEvents)
	}
	if summary.FailedEvents != 1 {
		t.Errorf("Summary().FailedEvents = %d, want 1", summary.FailedEvents)
	}
	if summary.UniqueUsers != 2 {
		t.Errorf("Summary().UniqueUsers = %d, want 2", summary.UniqueUsers)
	}
	if len(summary.ByAction) != 3 {
		t.Errorf("Summary().ByAction has %d entries, want 3", len(summary.ByAction))
	}
	if summary.ByAction[string(ActionAuthLogin)] != 1 {
		t.Errorf("Summary().ByAction[auth.login] = %d, want 1", summary.ByAction[string(ActionAuthLogin)])
	}
}
