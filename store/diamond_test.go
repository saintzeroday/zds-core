package store

import (
	"encoding/json"
	"testing"
	"time"
)

func TestInsertAndGetDiamondEvent(t *testing.T) {
	db := mustOpen(t)

	ts := time.Now().Truncate(time.Second)
	id, err := db.InsertDiamondEvent(1, 0, ts, "delivery", "APT28", "185.0.0.1", "spearphish", "corp-mail", "T1566.001", "alert", 42, 0.85, "phishing email detected", "analyst1")
	if err != nil {
		t.Fatalf("InsertDiamondEvent() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertDiamondEvent() returned id 0, want non-zero")
	}

	got, err := db.GetDiamondEvent(id, 1)
	if err != nil {
		t.Fatalf("GetDiamondEvent(%d) error = %v", id, err)
	}
	if got == nil {
		t.Fatalf("GetDiamondEvent(%d) = nil, want event", id)
	}
	if got.Phase != "delivery" {
		t.Errorf("Phase = %q, want %q", got.Phase, "delivery")
	}
	if got.Adversary != "APT28" {
		t.Errorf("Adversary = %q, want %q", got.Adversary, "APT28")
	}
	if got.Infrastructure != "185.0.0.1" {
		t.Errorf("Infrastructure = %q, want %q", got.Infrastructure, "185.0.0.1")
	}
	if got.Capability != "spearphish" {
		t.Errorf("Capability = %q, want %q", got.Capability, "spearphish")
	}
	if got.Victim != "corp-mail" {
		t.Errorf("Victim = %q, want %q", got.Victim, "corp-mail")
	}
	if got.TechniqueIDs != "T1566.001" {
		t.Errorf("TechniqueIDs = %q, want %q", got.TechniqueIDs, "T1566.001")
	}
	if got.SourceType != "alert" {
		t.Errorf("SourceType = %q, want %q", got.SourceType, "alert")
	}
	if got.SourceID != 42 {
		t.Errorf("SourceID = %d, want %d", got.SourceID, 42)
	}
	if got.Confidence != 0.85 {
		t.Errorf("Confidence = %f, want %f", got.Confidence, 0.85)
	}
	if got.CreatedBy != "analyst1" {
		t.Errorf("CreatedBy = %q, want %q", got.CreatedBy, "analyst1")
	}
}

func TestGetDiamondEventNotFound(t *testing.T) {
	db := mustOpen(t)

	got, err := db.GetDiamondEvent(999, 1)
	if err != nil {
		t.Fatalf("GetDiamondEvent(999) error = %v", err)
	}
	if got != nil {
		t.Errorf("GetDiamondEvent(999) = %+v, want nil", got)
	}
}

func TestListDiamondEvents(t *testing.T) {
	db := mustOpen(t)

	ts := time.Now().Truncate(time.Second)
	for i := 0; i < 5; i++ {
		_, err := db.InsertDiamondEvent(1, 0, ts.Add(time.Duration(i)*time.Minute), "recon", "APT29", "", "", "", "", "alert", 0, 0.5, "", "bot")
		if err != nil {
			t.Fatalf("InsertDiamondEvent() error = %v", err)
		}
	}

	all, err := db.ListDiamondEvents(1, 0)
	if err != nil {
		t.Fatalf("ListDiamondEvents(1, 0) error = %v", err)
	}
	if len(all) != 5 {
		t.Errorf("ListDiamondEvents(1, 0) returned %d events, want 5", len(all))
	}

	limited, err := db.ListDiamondEvents(1, 3)
	if err != nil {
		t.Fatalf("ListDiamondEvents(1, 3) error = %v", err)
	}
	if len(limited) != 3 {
		t.Errorf("ListDiamondEvents(1, 3) returned %d events, want 3", len(limited))
	}

	// different tenant should return nothing
	empty, err := db.ListDiamondEvents(99, 0)
	if err != nil {
		t.Fatalf("ListDiamondEvents(99, 0) error = %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("ListDiamondEvents(99, 0) returned %d events, want 0", len(empty))
	}
}

func TestListDiamondEventsByThread(t *testing.T) {
	db := mustOpen(t)

	ts := time.Now().Truncate(time.Second)
	threadID := int64(10)

	_, err := db.InsertDiamondEvent(1, threadID, ts, "recon", "APT28", "", "", "", "", "alert", 0, 0.5, "", "bot")
	if err != nil {
		t.Fatalf("InsertDiamondEvent() error = %v", err)
	}
	_, err = db.InsertDiamondEvent(1, threadID, ts.Add(time.Minute), "delivery", "APT28", "", "", "", "", "alert", 0, 0.7, "", "bot")
	if err != nil {
		t.Fatalf("InsertDiamondEvent() error = %v", err)
	}
	// different thread
	_, err = db.InsertDiamondEvent(1, 99, ts, "recon", "APT29", "", "", "", "", "alert", 0, 0.3, "", "bot")
	if err != nil {
		t.Fatalf("InsertDiamondEvent() error = %v", err)
	}

	got, err := db.ListDiamondEventsByThread(threadID, 1)
	if err != nil {
		t.Fatalf("ListDiamondEventsByThread(%d) error = %v", threadID, err)
	}
	if len(got) != 2 {
		t.Errorf("ListDiamondEventsByThread(%d) returned %d events, want 2", threadID, len(got))
	}
	// should be ordered by timestamp ASC
	if len(got) == 2 && got[0].Phase != "recon" {
		t.Errorf("first event Phase = %q, want %q (ASC order)", got[0].Phase, "recon")
	}
}

func TestListDiamondEventsByPhase(t *testing.T) {
	db := mustOpen(t)

	ts := time.Now().Truncate(time.Second)
	_, err := db.InsertDiamondEvent(1, 0, ts, "recon", "APT28", "", "", "", "", "alert", 0, 0.5, "", "bot")
	if err != nil {
		t.Fatalf("InsertDiamondEvent() error = %v", err)
	}
	_, err = db.InsertDiamondEvent(1, 0, ts, "delivery", "APT28", "", "", "", "", "alert", 0, 0.7, "", "bot")
	if err != nil {
		t.Fatalf("InsertDiamondEvent() error = %v", err)
	}
	_, err = db.InsertDiamondEvent(1, 0, ts, "recon", "APT29", "", "", "", "", "alert", 0, 0.3, "", "bot")
	if err != nil {
		t.Fatalf("InsertDiamondEvent() error = %v", err)
	}

	got, err := db.ListDiamondEventsByPhase(1, "recon")
	if err != nil {
		t.Fatalf("ListDiamondEventsByPhase(1, recon) error = %v", err)
	}
	if len(got) != 2 {
		t.Errorf("ListDiamondEventsByPhase(1, recon) returned %d events, want 2", len(got))
	}

	got, err = db.ListDiamondEventsByPhase(1, "delivery")
	if err != nil {
		t.Fatalf("ListDiamondEventsByPhase(1, delivery) error = %v", err)
	}
	if len(got) != 1 {
		t.Errorf("ListDiamondEventsByPhase(1, delivery) returned %d events, want 1", len(got))
	}
}

func TestListDiamondEventsByAdversary(t *testing.T) {
	db := mustOpen(t)

	ts := time.Now().Truncate(time.Second)
	_, err := db.InsertDiamondEvent(1, 0, ts, "recon", "APT28", "", "", "", "", "alert", 0, 0.5, "", "bot")
	if err != nil {
		t.Fatalf("InsertDiamondEvent() error = %v", err)
	}
	_, err = db.InsertDiamondEvent(1, 0, ts, "recon", "APT29", "", "", "", "", "alert", 0, 0.3, "", "bot")
	if err != nil {
		t.Fatalf("InsertDiamondEvent() error = %v", err)
	}

	got, err := db.ListDiamondEventsByAdversary(1, "APT28")
	if err != nil {
		t.Fatalf("ListDiamondEventsByAdversary(1, APT28) error = %v", err)
	}
	if len(got) != 1 {
		t.Errorf("ListDiamondEventsByAdversary(1, APT28) returned %d events, want 1", len(got))
	}
	if len(got) == 1 && got[0].Adversary != "APT28" {
		t.Errorf("Adversary = %q, want %q", got[0].Adversary, "APT28")
	}
}

func TestDeleteDiamondEvent(t *testing.T) {
	db := mustOpen(t)

	ts := time.Now().Truncate(time.Second)
	id, err := db.InsertDiamondEvent(1, 0, ts, "recon", "APT28", "", "", "", "", "alert", 0, 0.5, "", "bot")
	if err != nil {
		t.Fatalf("InsertDiamondEvent() error = %v", err)
	}

	if err := db.DeleteDiamondEvent(id, 1); err != nil {
		t.Fatalf("DeleteDiamondEvent(%d) error = %v", id, err)
	}

	got, err := db.GetDiamondEvent(id, 1)
	if err != nil {
		t.Fatalf("GetDiamondEvent(%d) error = %v", id, err)
	}
	if got != nil {
		t.Errorf("GetDiamondEvent(%d) after delete = %+v, want nil", id, got)
	}
}

func TestInsertAndGetActivityThread(t *testing.T) {
	db := mustOpen(t)

	id, err := db.InsertActivityThread(1, "APT28 Campaign", "APT28", "fancy-bear-2026")
	if err != nil {
		t.Fatalf("InsertActivityThread() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertActivityThread() returned id 0, want non-zero")
	}

	got, err := db.GetActivityThread(id, 1)
	if err != nil {
		t.Fatalf("GetActivityThread(%d) error = %v", id, err)
	}
	if got == nil {
		t.Fatalf("GetActivityThread(%d) = nil, want thread", id)
	}
	if got.Name != "APT28 Campaign" {
		t.Errorf("Name = %q, want %q", got.Name, "APT28 Campaign")
	}
	if got.Adversary != "APT28" {
		t.Errorf("Adversary = %q, want %q", got.Adversary, "APT28")
	}
	if got.Campaign != "fancy-bear-2026" {
		t.Errorf("Campaign = %q, want %q", got.Campaign, "fancy-bear-2026")
	}
	if got.Status != "active" {
		t.Errorf("Status = %q, want %q", got.Status, "active")
	}
}

func TestGetActivityThreadNotFound(t *testing.T) {
	db := mustOpen(t)

	got, err := db.GetActivityThread(999, 1)
	if err != nil {
		t.Fatalf("GetActivityThread(999) error = %v", err)
	}
	if got != nil {
		t.Errorf("GetActivityThread(999) = %+v, want nil", got)
	}
}

func TestListActivityThreads(t *testing.T) {
	db := mustOpen(t)

	_, err := db.InsertActivityThread(1, "Thread A", "APT28", "campaign-a")
	if err != nil {
		t.Fatalf("InsertActivityThread() error = %v", err)
	}
	_, err = db.InsertActivityThread(1, "Thread B", "APT29", "campaign-b")
	if err != nil {
		t.Fatalf("InsertActivityThread() error = %v", err)
	}

	got, err := db.ListActivityThreads(1)
	if err != nil {
		t.Fatalf("ListActivityThreads(1) error = %v", err)
	}
	if len(got) != 2 {
		t.Errorf("ListActivityThreads(1) returned %d threads, want 2", len(got))
	}

	// different tenant should return nothing
	empty, err := db.ListActivityThreads(99)
	if err != nil {
		t.Fatalf("ListActivityThreads(99) error = %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("ListActivityThreads(99) returned %d threads, want 0", len(empty))
	}
}

func TestListActiveThreads(t *testing.T) {
	db := mustOpen(t)

	id1, err := db.InsertActivityThread(1, "Active Thread", "APT28", "campaign-a")
	if err != nil {
		t.Fatalf("InsertActivityThread() error = %v", err)
	}
	id2, err := db.InsertActivityThread(1, "Closed Thread", "APT29", "campaign-b")
	if err != nil {
		t.Fatalf("InsertActivityThread() error = %v", err)
	}
	_ = id1

	if err := db.UpdateThreadStatus(id2, "closed", 1); err != nil {
		t.Fatalf("UpdateThreadStatus(%d, closed) error = %v", id2, err)
	}

	got, err := db.ListActiveThreads(1)
	if err != nil {
		t.Fatalf("ListActiveThreads(1) error = %v", err)
	}
	if len(got) != 1 {
		t.Errorf("ListActiveThreads(1) returned %d threads, want 1", len(got))
	}
	if len(got) == 1 && got[0].Name != "Active Thread" {
		t.Errorf("Name = %q, want %q", got[0].Name, "Active Thread")
	}
}

func TestUpdateThreadStatus(t *testing.T) {
	db := mustOpen(t)

	id, err := db.InsertActivityThread(1, "Thread", "APT28", "campaign")
	if err != nil {
		t.Fatalf("InsertActivityThread() error = %v", err)
	}

	tests := []struct {
		name   string
		status string
	}{
		{"to closed", "closed"},
		{"to merged", "merged"},
		{"back to active", "active"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := db.UpdateThreadStatus(id, tt.status, 1); err != nil {
				t.Errorf("UpdateThreadStatus(%d, %q) error = %v", id, tt.status, err)
				return
			}
			got, err := db.GetActivityThread(id, 1)
			if err != nil {
				t.Errorf("GetActivityThread(%d) error = %v", id, err)
				return
			}
			if got == nil {
				t.Errorf("GetActivityThread(%d) = nil after status update", id)
				return
			}
			if got.Status != tt.status {
				t.Errorf("Status = %q, want %q", got.Status, tt.status)
			}
		})
	}
}

func TestLinkIncidentToThread(t *testing.T) {
	db := mustOpen(t)

	threadID, err := db.InsertActivityThread(1, "Thread", "APT28", "campaign")
	if err != nil {
		t.Fatalf("InsertActivityThread() error = %v", err)
	}

	// link first incident
	if err := db.LinkIncidentToThread(threadID, 100, 1); err != nil {
		t.Fatalf("LinkIncidentToThread(%d, 100) error = %v", threadID, err)
	}

	// link second incident
	if err := db.LinkIncidentToThread(threadID, 200, 1); err != nil {
		t.Fatalf("LinkIncidentToThread(%d, 200) error = %v", threadID, err)
	}

	// duplicate link should be a no-op
	if err := db.LinkIncidentToThread(threadID, 100, 1); err != nil {
		t.Fatalf("LinkIncidentToThread(%d, 100) duplicate error = %v", threadID, err)
	}

	got, err := db.GetActivityThread(threadID, 1)
	if err != nil {
		t.Fatalf("GetActivityThread(%d) error = %v", threadID, err)
	}
	if got == nil {
		t.Fatalf("GetActivityThread(%d) = nil, want thread", threadID)
	}

	var ids []int64
	if err := json.Unmarshal([]byte(got.IncidentIDs), &ids); err != nil {
		t.Fatalf("json.Unmarshal incident_ids %q error = %v", got.IncidentIDs, err)
	}
	if len(ids) != 2 {
		t.Errorf("incident_ids has %d entries, want 2", len(ids))
	}
	if len(ids) >= 2 {
		if ids[0] != 100 {
			t.Errorf("incident_ids[0] = %d, want 100", ids[0])
		}
		if ids[1] != 200 {
			t.Errorf("incident_ids[1] = %d, want 200", ids[1])
		}
	}
}

func TestUpdateThreadTimestamps(t *testing.T) {
	db := mustOpen(t)

	threadID, err := db.InsertActivityThread(1, "Thread", "APT28", "campaign")
	if err != nil {
		t.Fatalf("InsertActivityThread() error = %v", err)
	}

	early := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	late := time.Now().Add(-1 * time.Hour).Truncate(time.Second)

	_, err = db.InsertDiamondEvent(1, threadID, early, "recon", "APT28", "", "", "", "", "alert", 0, 0.5, "", "bot")
	if err != nil {
		t.Fatalf("InsertDiamondEvent() error = %v", err)
	}
	_, err = db.InsertDiamondEvent(1, threadID, late, "delivery", "APT28", "", "", "", "", "alert", 0, 0.7, "", "bot")
	if err != nil {
		t.Fatalf("InsertDiamondEvent() error = %v", err)
	}

	if err := db.UpdateThreadTimestamps(threadID, 1); err != nil {
		t.Fatalf("UpdateThreadTimestamps(%d) error = %v", threadID, err)
	}

	got, err := db.GetActivityThread(threadID, 1)
	if err != nil {
		t.Fatalf("GetActivityThread(%d) error = %v", threadID, err)
	}
	if got == nil {
		t.Fatalf("GetActivityThread(%d) = nil, want thread", threadID)
	}
	if got.EventCount != 2 {
		t.Errorf("EventCount = %d, want 2", got.EventCount)
	}
}
