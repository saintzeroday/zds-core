package store

import (
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func TestInsertAndGetRemoteSession(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	s := &model.RemoteSession{
		SessionID:   "sess-001",
		AgentID:     "agent-abc",
		TenantID:    1,
		SessionType: "terminal",
		Status:      "pending",
		InitiatedBy: "admin",
		Width:       120,
		Height:      40,
		StartedAt:   now,
	}

	id, err := db.InsertRemoteSession(s)
	if err != nil {
		t.Fatalf("InsertRemoteSession() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertRemoteSession() returned id 0, want non-zero")
	}

	got, err := db.GetRemoteSession("sess-001")
	if err != nil {
		t.Fatalf("GetRemoteSession() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetRemoteSession() = nil, want session")
	}
	if got.SessionID != "sess-001" {
		t.Errorf("SessionID = %q, want %q", got.SessionID, "sess-001")
	}
	if got.AgentID != "agent-abc" {
		t.Errorf("AgentID = %q, want %q", got.AgentID, "agent-abc")
	}
	if got.Width != 120 {
		t.Errorf("Width = %d, want 120", got.Width)
	}
	if got.Height != 40 {
		t.Errorf("Height = %d, want 40", got.Height)
	}
	if got.Status != "pending" {
		t.Errorf("Status = %q, want %q", got.Status, "pending")
	}
	if got.InitiatedBy != "admin" {
		t.Errorf("InitiatedBy = %q, want %q", got.InitiatedBy, "admin")
	}
}

func TestGetRemoteSession_NotFound(t *testing.T) {
	db := mustOpen(t)
	got, err := db.GetRemoteSession("nonexistent")
	if err != nil {
		t.Fatalf("GetRemoteSession() error = %v", err)
	}
	if got != nil {
		t.Errorf("GetRemoteSession(nonexistent) = %v, want nil", got)
	}
}

func TestUpdateRemoteSessionStatus(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	s := &model.RemoteSession{
		SessionID:   "sess-002",
		AgentID:     "agent-def",
		TenantID:    1,
		SessionType: "desktop",
		Status:      "pending",
		Width:       1920,
		Height:      1080,
		StartedAt:   now,
	}
	if _, err := db.InsertRemoteSession(s); err != nil {
		t.Fatalf("InsertRemoteSession() error = %v", err)
	}

	if err := db.UpdateRemoteSessionStatus("sess-002", "active"); err != nil {
		t.Fatalf("UpdateRemoteSessionStatus() error = %v", err)
	}

	got, err := db.GetRemoteSession("sess-002")
	if err != nil {
		t.Fatalf("GetRemoteSession() error = %v", err)
	}
	if got.Status != "active" {
		t.Errorf("Status = %q, want %q", got.Status, "active")
	}
}

func TestEndRemoteSession(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	s := &model.RemoteSession{
		SessionID:   "sess-003",
		AgentID:     "agent-ghi",
		TenantID:    1,
		SessionType: "terminal",
		Status:      "active",
		Width:       80,
		Height:      24,
		StartedAt:   now,
	}
	if _, err := db.InsertRemoteSession(s); err != nil {
		t.Fatalf("InsertRemoteSession() error = %v", err)
	}

	if err := db.EndRemoteSession("sess-003", 4096, 2048); err != nil {
		t.Fatalf("EndRemoteSession() error = %v", err)
	}

	got, err := db.GetRemoteSession("sess-003")
	if err != nil {
		t.Fatalf("GetRemoteSession() error = %v", err)
	}
	if got.Status != "closed" {
		t.Errorf("Status = %q, want %q", got.Status, "closed")
	}
	if got.BytesSent != 4096 {
		t.Errorf("BytesSent = %d, want 4096", got.BytesSent)
	}
	if got.BytesRecv != 2048 {
		t.Errorf("BytesRecv = %d, want 2048", got.BytesRecv)
	}
	if got.EndedAt.IsZero() {
		t.Error("EndedAt is zero, want non-zero")
	}
}

func TestListRemoteSessions(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	sessions := []model.RemoteSession{
		{
			SessionID:   "sess-list-1",
			AgentID:     "agent-a",
			TenantID:    1,
			SessionType: "terminal",
			Status:      "closed",
			Width:       80,
			Height:      24,
			StartedAt:   now.Add(-2 * time.Hour),
		},
		{
			SessionID:   "sess-list-2",
			AgentID:     "agent-b",
			TenantID:    1,
			SessionType: "desktop",
			Status:      "active",
			Width:       1920,
			Height:      1080,
			StartedAt:   now.Add(-1 * time.Hour),
		},
		{
			SessionID:   "sess-list-3",
			AgentID:     "agent-a",
			TenantID:    1,
			SessionType: "terminal",
			Status:      "pending",
			Width:       120,
			Height:      40,
			StartedAt:   now,
		},
	}
	for i := range sessions {
		if _, err := db.InsertRemoteSession(&sessions[i]); err != nil {
			t.Fatalf("InsertRemoteSession(%d) error = %v", i, err)
		}
	}

	got, err := db.ListRemoteSessions(1)
	if err != nil {
		t.Fatalf("ListRemoteSessions() error = %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("ListRemoteSessions() returned %d sessions, want 3", len(got))
	}
	// Should be ordered by started_at DESC
	if got[0].SessionID != "sess-list-3" {
		t.Errorf("first session = %q, want %q", got[0].SessionID, "sess-list-3")
	}
	if got[2].SessionID != "sess-list-1" {
		t.Errorf("last session = %q, want %q", got[2].SessionID, "sess-list-1")
	}
}

func TestListActiveRemoteSessions(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	sessions := []model.RemoteSession{
		{
			SessionID:   "sess-active-1",
			AgentID:     "agent-x",
			TenantID:    1,
			SessionType: "terminal",
			Status:      "active",
			Width:       80,
			Height:      24,
			StartedAt:   now.Add(-1 * time.Hour),
		},
		{
			SessionID:   "sess-active-2",
			AgentID:     "agent-x",
			TenantID:    1,
			SessionType: "desktop",
			Status:      "pending",
			Width:       1920,
			Height:      1080,
			StartedAt:   now,
		},
		{
			SessionID:   "sess-active-3",
			AgentID:     "agent-x",
			TenantID:    1,
			SessionType: "terminal",
			Status:      "closed",
			Width:       80,
			Height:      24,
			StartedAt:   now.Add(-2 * time.Hour),
		},
		{
			SessionID:   "sess-active-4",
			AgentID:     "agent-y",
			TenantID:    1,
			SessionType: "terminal",
			Status:      "active",
			Width:       80,
			Height:      24,
			StartedAt:   now,
		},
	}
	for i := range sessions {
		if _, err := db.InsertRemoteSession(&sessions[i]); err != nil {
			t.Fatalf("InsertRemoteSession(%d) error = %v", i, err)
		}
	}

	got, err := db.ListActiveRemoteSessions("agent-x")
	if err != nil {
		t.Fatalf("ListActiveRemoteSessions() error = %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("ListActiveRemoteSessions() returned %d sessions, want 2", len(got))
	}
	// Should not include closed or other agents
	for _, s := range got {
		if s.AgentID != "agent-x" {
			t.Errorf("got session for agent %q, want agent-x", s.AgentID)
		}
		if s.Status != "active" && s.Status != "pending" {
			t.Errorf("got status %q, want active or pending", s.Status)
		}
	}
}
