package api

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/store"
)

func TestPersistentJobTrackerMarksInterruptedWithoutReplay(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	first := NewPersistentJobTracker(db)
	runningID, err := first.Start("scan", "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	first.Update(runningID, "scanner started")
	completeID, err := first.Start("sync", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	first.Complete(completeID, "fixture sync complete")

	restarted := NewPersistentJobTracker(db)
	interrupted := restarted.Get(runningID)
	if interrupted == nil || interrupted.Status != "interrupted" || interrupted.EndedAt.IsZero() {
		t.Fatalf("running job was not recovered as interrupted: %+v", interrupted)
	}
	if interrupted.Error == "" || interrupted.Message == "" {
		t.Fatalf("interrupted job lacks explicit recovery guidance: %+v", interrupted)
	}
	completed := restarted.Get(completeID)
	if completed == nil || completed.Status != "completed" || completed.Message != "fixture sync complete" {
		t.Fatalf("terminal job status was not restored: %+v", completed)
	}
	if !completed.EndedAt.Before(time.Now().Add(time.Second)) {
		t.Fatalf("unexpected completion timestamp: %v", completed.EndedAt)
	}
}

func TestPersistentJobTrackerFailsClosedWhenPersistenceUnavailable(t *testing.T) {
	tracker := NewPersistentJobTracker(nil)
	if _, err := tracker.Start("scan", "192.0.2.10"); err == nil {
		t.Fatal("job started without durable status storage")
	}
}
