package store

import (
	"testing"
	"time"
)

func TestInsertAuditEvent(t *testing.T) {
	db := mustOpen(t)

	id, err := db.InsertAuditEvent(1, "auth.login", "user-1", "alice", "192.168.1.10", "session", "s-1", "user logged in", true, "{}")
	if err != nil {
		t.Fatalf("InsertAuditEvent() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertAuditEvent() returned id 0, want non-zero")
	}

	// Insert a second event to verify auto-increment.
	id2, err := db.InsertAuditEvent(1, "auth.logout", "user-1", "alice", "192.168.1.10", "session", "s-1", "user logged out", true, "{}")
	if err != nil {
		t.Fatalf("InsertAuditEvent() second call error = %v", err)
	}
	if id2 <= id {
		t.Errorf("InsertAuditEvent() second id = %d, want > %d", id2, id)
	}
}

func TestListAuditEvents(t *testing.T) {
	db := mustOpen(t)

	// Insert 3 events.
	for i := 0; i < 3; i++ {
		_, err := db.InsertAuditEvent(1, "data.access", "user-1", "alice", "", "asset", "a-1", "accessed asset", true, "{}")
		if err != nil {
			t.Fatalf("InsertAuditEvent() error = %v", err)
		}
	}

	// List all.
	all, err := db.ListAuditEvents(1, 0)
	if err != nil {
		t.Fatalf("ListAuditEvents(limit=0) error = %v", err)
	}
	if len(all) != 3 {
		t.Errorf("ListAuditEvents(limit=0) returned %d events, want 3", len(all))
	}

	// List with limit.
	limited, err := db.ListAuditEvents(1, 2)
	if err != nil {
		t.Fatalf("ListAuditEvents(limit=2) error = %v", err)
	}
	if len(limited) != 2 {
		t.Errorf("ListAuditEvents(limit=2) returned %d events, want 2", len(limited))
	}

	// Different tenant returns nothing.
	other, err := db.ListAuditEvents(99, 0)
	if err != nil {
		t.Fatalf("ListAuditEvents(tenant=99) error = %v", err)
	}
	if len(other) != 0 {
		t.Errorf("ListAuditEvents(tenant=99) returned %d events, want 0", len(other))
	}
}

func TestListAuditEventsByUser(t *testing.T) {
	db := mustOpen(t)

	_, _ = db.InsertAuditEvent(1, "auth.login", "user-1", "alice", "", "", "", "login", true, "{}")
	_, _ = db.InsertAuditEvent(1, "auth.login", "user-2", "bob", "", "", "", "login", true, "{}")
	_, _ = db.InsertAuditEvent(1, "data.access", "user-1", "alice", "", "", "", "access", true, "{}")

	events, err := db.ListAuditEventsByUser(1, "user-1", 0)
	if err != nil {
		t.Fatalf("ListAuditEventsByUser() error = %v", err)
	}
	if len(events) != 2 {
		t.Errorf("ListAuditEventsByUser(user-1) returned %d events, want 2", len(events))
	}

	events2, err := db.ListAuditEventsByUser(1, "user-2", 0)
	if err != nil {
		t.Fatalf("ListAuditEventsByUser(user-2) error = %v", err)
	}
	if len(events2) != 1 {
		t.Errorf("ListAuditEventsByUser(user-2) returned %d events, want 1", len(events2))
	}
}

func TestListAuditEventsByAction(t *testing.T) {
	db := mustOpen(t)

	_, _ = db.InsertAuditEvent(1, "auth.login", "user-1", "alice", "", "", "", "login", true, "{}")
	_, _ = db.InsertAuditEvent(1, "auth.login", "user-2", "bob", "", "", "", "login", true, "{}")
	_, _ = db.InsertAuditEvent(1, "data.access", "user-1", "alice", "", "", "", "access", true, "{}")

	events, err := db.ListAuditEventsByAction(1, "auth.login", 0)
	if err != nil {
		t.Fatalf("ListAuditEventsByAction() error = %v", err)
	}
	if len(events) != 2 {
		t.Errorf("ListAuditEventsByAction(auth.login) returned %d events, want 2", len(events))
	}

	events2, err := db.ListAuditEventsByAction(1, "data.access", 0)
	if err != nil {
		t.Fatalf("ListAuditEventsByAction(data.access) error = %v", err)
	}
	if len(events2) != 1 {
		t.Errorf("ListAuditEventsByAction(data.access) returned %d events, want 1", len(events2))
	}
}

func TestListAuditEventsByTimeRange(t *testing.T) {
	db := mustOpen(t)

	// Insert events — SQLite uses CURRENT_TIMESTAMP so all will be "now".
	_, _ = db.InsertAuditEvent(1, "auth.login", "user-1", "alice", "", "", "", "login", true, "{}")
	_, _ = db.InsertAuditEvent(1, "data.access", "user-1", "alice", "", "", "", "access", true, "{}")

	now := time.Now()
	from := now.Add(-1 * time.Hour)
	to := now.Add(1 * time.Hour)

	events, err := db.ListAuditEventsByTimeRange(1, from, to)
	if err != nil {
		t.Fatalf("ListAuditEventsByTimeRange() error = %v", err)
	}
	if len(events) != 2 {
		t.Errorf("ListAuditEventsByTimeRange() returned %d events, want 2", len(events))
	}

	// Range in the past should return nothing.
	pastFrom := now.Add(-3 * time.Hour)
	pastTo := now.Add(-2 * time.Hour)
	empty, err := db.ListAuditEventsByTimeRange(1, pastFrom, pastTo)
	if err != nil {
		t.Fatalf("ListAuditEventsByTimeRange(past) error = %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("ListAuditEventsByTimeRange(past) returned %d events, want 0", len(empty))
	}
}

func TestAuditEventSummary(t *testing.T) {
	db := mustOpen(t)

	_, _ = db.InsertAuditEvent(1, "auth.login", "user-1", "alice", "", "", "", "login ok", true, "{}")
	_, _ = db.InsertAuditEvent(1, "auth.login_failed", "user-2", "bob", "", "", "", "bad password", false, "{}")
	_, _ = db.InsertAuditEvent(1, "data.access", "user-1", "alice", "", "", "", "viewed asset", true, "{}")

	total, failed, unique, err := db.AuditEventSummary(1)
	if err != nil {
		t.Fatalf("AuditEventSummary() error = %v", err)
	}
	if total != 3 {
		t.Errorf("AuditEventSummary() totalEvents = %d, want 3", total)
	}
	if failed != 1 {
		t.Errorf("AuditEventSummary() failedEvents = %d, want 1", failed)
	}
	if unique != 2 {
		t.Errorf("AuditEventSummary() uniqueUsers = %d, want 2", unique)
	}

	// Empty tenant.
	total2, failed2, unique2, err := db.AuditEventSummary(99)
	if err != nil {
		t.Fatalf("AuditEventSummary(tenant=99) error = %v", err)
	}
	if total2 != 0 || failed2 != 0 || unique2 != 0 {
		t.Errorf("AuditEventSummary(tenant=99) = (%d, %d, %d), want (0, 0, 0)", total2, failed2, unique2)
	}
}
