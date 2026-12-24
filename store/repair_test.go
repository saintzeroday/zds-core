package store

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/saintzeroday/zds-core/model"
)

func TestRepairPersistenceAtomicAndTenantScoped(t *testing.T) {
	db := mustOpen(t)
	ctx := context.Background()
	r := &model.RepairRun{Contract: model.RepairContract{ID: "sample", TenantID: 1}, Status: "baseline_pending"}
	if err := db.SaveRepairRun(ctx, r, -1); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRepairRun(ctx, r, -1); err == nil {
		t.Fatal("existing run overwritten")
	}
	if _, err := db.LoadRepairRun(ctx, 2, "sample"); err == nil {
		t.Fatal("cross tenant read")
	}
	if _, err := db.conn.Exec(`CREATE TRIGGER fail_repair_event BEFORE INSERT ON repair_events BEGIN SELECT RAISE(ABORT,'test event failure'); END`); err != nil {
		t.Fatal(err)
	}
	r.Status = "awaiting_review"
	r.Revision = 1
	if err := db.SaveRepairRun(ctx, r, 0); err == nil {
		t.Fatal("failed event accepted")
	}
	loaded, err := db.LoadRepairRun(ctx, 1, "sample")
	if err != nil || loaded.Status != "baseline_pending" || loaded.Revision != 0 {
		t.Fatal("partial transition committed", err)
	}
	if _, err = db.conn.Exec(`UPDATE repair_runs SET state_json='{}' WHERE run_id='sample'`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.LoadRepairRun(ctx, 1, "sample"); err == nil {
		t.Fatal("corrupted state loaded")
	}
}
func TestRepairLockRejectsSymlinkAndReleases(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux repair locking")
	}
	name := filepath.Join(t.TempDir(), "core.db")
	db, err := Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	unlock, err := db.LockRepairRun(context.Background(), 1, "sample")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.LockRepairRun(context.Background(), 1, "sample"); err == nil {
		t.Fatal("duplicate lock admitted")
	}
	unlock()
	unlock, err = db.LockRepairRun(context.Background(), 1, "sample")
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	another := filepath.Join(t.TempDir(), "core.db")
	other, err := Open(another)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err = os.Symlink(filepath.Dir(name), another+".repair-locks"); err != nil {
		t.Fatal(err)
	}
	if _, err = other.LockRepairRun(context.Background(), 1, "sample"); err == nil {
		t.Fatal("symlink lock directory admitted")
	}
}
