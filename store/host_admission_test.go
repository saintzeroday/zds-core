//go:build linux || darwin

package store

import (
	"context"
	"errors"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func hostFixture(t *testing.T, capacity execution.Capacity, wait time.Duration) (*DB, *HostAdmission, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, "locks")
	if err := os.Mkdir(lock, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "generated.sqlite")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	h, err := db.NewHostAdmission(context.Background(), HostAdmissionPolicy{HostID: "synthetic-host", AuthorityID: "synthetic-authority", LockDirectory: lock, Capacity: capacity}, wait)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return db, h, path
}
func hostTask() execution.TaskSpec {
	return execution.TaskSpec{TenantID: 1, TaskID: "synthetic-task", Limits: execution.DefaultLimits()}
}
func oneHostCapacity() execution.Capacity {
	return execution.Capacity{CPUs: 1, MemoryMiB: 512, WorkspaceMiB: 128, Tasks: 1}
}
func hostRows(t *testing.T, h *HostAdmission) []HostReservation {
	t.Helper()
	rows, err := h.Reservations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return rows
}
func hostRelease(t *testing.T, r execution.ResourceReservation) {
	t.Helper()
	if err := r.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestHostAdmissionPolicyAndPersistence(t *testing.T) {
	db, h, path := hostFixture(t, oneHostCapacity(), 0)
	for _, change := range []func(*HostAdmissionPolicy){func(p *HostAdmissionPolicy) { p.AuthorityID = "other" }, func(p *HostAdmissionPolicy) { p.Capacity.Tasks++ }, func(p *HostAdmissionPolicy) { p.LockDirectory = filepath.Dir(p.LockDirectory) }} {
		p := h.policy
		change(&p)
		if v, err := db.NewHostAdmission(context.Background(), p, 0); err == nil {
			v.Close()
			t.Fatal("changed policy admitted")
		}
	}
	r, err := h.Reserve(context.Background(), hostTask())
	if err != nil {
		t.Fatal(err)
	}
	rows := hostRows(t, h)
	if len(rows) != 1 {
		t.Fatal(rows)
	}
	other, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	h2, err := other.NewHostAdmission(context.Background(), h.policy, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	if _, err := h2.Reserve(context.Background(), hostTask()); !errors.Is(err, execution.ErrCapacity) {
		t.Fatal(err)
	}
	if err := h2.Reconcile(context.Background(), rows[0].ID, nil); !errors.Is(err, ErrReservationOwned) {
		t.Fatal(err)
	}
	hostRelease(t, r)
	r2, err := h2.Reserve(context.Background(), hostTask())
	if err != nil {
		t.Fatal(err)
	}
	hostRelease(t, r2)
}
func TestHostAdmissionAtomicDimensions(t *testing.T) {
	cases := []struct {
		name     string
		capacity execution.Capacity
	}{
		{"cpu", execution.Capacity{CPUs: 1, MemoryMiB: 4096, WorkspaceMiB: 1024, Tasks: 4}},
		{"memory", execution.Capacity{CPUs: 4, MemoryMiB: 768, WorkspaceMiB: 1024, Tasks: 4}},
		{"workspace", execution.Capacity{CPUs: 4, MemoryMiB: 4096, WorkspaceMiB: 192, Tasks: 4}},
		{"tasks", execution.Capacity{CPUs: 4, MemoryMiB: 4096, WorkspaceMiB: 1024, Tasks: 1}}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, h, _ := hostFixture(t, tc.capacity, 0)
			r, err := h.Reserve(context.Background(), hostTask())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.Reserve(context.Background(), hostTask()); !errors.Is(err, execution.ErrCapacity) {
				t.Fatal(err)
			}
			if len(hostRows(t, h)) != 1 {
				t.Fatal("partial reservation")
			}
			hostRelease(t, r)
		})
	}
}
func TestHostAdmissionThreadRace(t *testing.T) {
	_, h, _ := hostFixture(t, oneHostCapacity(), 0)
	var wg sync.WaitGroup
	winners := make(chan execution.ResourceReservation, 32)
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := h.Reserve(context.Background(), hostTask())
			if err == nil {
				winners <- r
			} else if !errors.Is(err, execution.ErrCapacity) {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(winners)
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	n := 0
	for r := range winners {
		n++
		hostRelease(t, r)
	}
	if n != 1 {
		t.Fatalf("winners=%d", n)
	}
}
func TestHostAdmissionWaitCancellationAndDatabaseContention(t *testing.T) {
	db, h, _ := hostFixture(t, oneHostCapacity(), time.Second)
	r, err := h.Reserve(context.Background(), hostTask())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Reserve(ctx, hostTask()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 45*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := h.Reserve(ctx, hostTask()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("slow cancellation")
	}
	done := make(chan error, 1)
	go func() {
		r, err := h.Reserve(context.Background(), hostTask())
		if err == nil {
			err = r.Release(context.Background())
			r.Close()
		}
		done <- err
	}()
	time.Sleep(30 * time.Millisecond)
	hostRelease(t, r)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	tx, err := db.conn.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE execution_hosts SET tasks=tasks WHERE host_id=?`, h.policy.HostID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err := h.Reserve(ctx, hostTask()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("busy handler defeated cancellation")
	}
}

type hostReconcilerFunc func(context.Context, HostReservation) error

func (f hostReconcilerFunc) ReconcileHostEnvironment(ctx context.Context, r HostReservation) error {
	return f(ctx, r)
}
func TestHostAdmissionUnknownRecoveryAndReleaseFailure(t *testing.T) {
	db, h, _ := hostFixture(t, oneHostCapacity(), 0)
	r, err := h.Reserve(context.Background(), hostTask())
	if err != nil {
		t.Fatal(err)
	}
	env := execution.ExecutionEnvironment{ID: "generated-env", Backend: "synthetic", Image: "fixture"}
	if err := r.BindEnvironment(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if err := r.ConfirmEnvironment(context.Background()); err != nil {
		t.Fatal(err)
	}
	row := hostRows(t, h)[0]
	called := false
	proof := hostReconcilerFunc(func(_ context.Context, p HostReservation) error {
		called = true
		if p.Environment != env || p.RequestDigest != execution.TaskDigest(hostTask()) || p.AuthorityID != h.policy.AuthorityID {
			return errors.New("binding mismatch")
		}
		return nil
	})
	if err := h.Reconcile(context.Background(), row.ID, proof); !errors.Is(err, ErrReservationOwned) || called {
		t.Fatalf("live reconcile=%v called=%v", err, called)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.Release(context.Background()); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal(err)
	}
	if err := h.Reconcile(context.Background(), row.ID, nil); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal(err)
	}
	unknown := hostReconcilerFunc(func(context.Context, HostReservation) error { return errors.New("worker still possible") })
	if err := h.Reconcile(context.Background(), row.ID, unknown); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal(err)
	}
	if len(hostRows(t, h)) != 1 {
		t.Fatal("unknown worker freed")
	}
	if _, err := db.conn.Exec(`CREATE TRIGGER synthetic_delete_failure BEFORE DELETE ON execution_host_reservations BEGIN SELECT RAISE(ABORT,'synthetic failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := h.Reconcile(context.Background(), row.ID, proof); err == nil {
		t.Fatal("delete failure ignored")
	}
	if len(hostRows(t, h)) != 1 {
		t.Fatal("failed delete freed capacity")
	}
	if _, err := db.conn.Exec(`DROP TRIGGER synthetic_delete_failure`); err != nil {
		t.Fatal(err)
	}
	if err := h.Reconcile(context.Background(), row.ID, proof); err != nil {
		t.Fatal(err)
	}
	if len(hostRows(t, h)) != 0 {
		t.Fatal("verified recovery retained")
	}
}
func TestHostAdmissionMigration43Upgrade(t *testing.T) {
	db, _, path := hostFixture(t, oneHostCapacity(), 0)
	for _, s := range []string{`DROP TABLE execution_host_reservations`, `DROP TABLE execution_hosts`, `DELETE FROM schema_migrations WHERE version=44`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	other, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	v, err := other.SchemaVersion()
	if err != nil || v != LatestSchemaVersion() {
		t.Fatalf("version=%d err=%v want=%d", v, err, LatestSchemaVersion())
	}
}
func TestHostAdmissionRejectsReplacedLockIdentity(t *testing.T) {
	db, h, _ := hostFixture(t, oneHostCapacity(), 0)
	r, err := h.Reserve(context.Background(), hostTask())
	if err != nil {
		t.Fatal(err)
	}
	row := hostRows(t, h)[0]
	path := filepath.Join(h.policy.LockDirectory, row.ID)
	if err := os.Rename(path, path+"-original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := h.Reconcile(context.Background(), row.ID, nil); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal(err)
	}
	if len(hostRows(t, h)) != 1 {
		t.Fatal("replacement lock freed a live owner")
	}
	hostRelease(t, r)
	if err := os.Rename(h.policy.LockDirectory, h.policy.LockDirectory+"-original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(h.policy.LockDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if h2, err := db.NewHostAdmission(context.Background(), h.policy, 0); !errors.Is(err, ErrHostPolicy) {
		if h2 != nil {
			h2.Close()
		}
		t.Fatal(err)
	}
}

func TestHostAdmissionRejectsMemoryDatabase(t *testing.T) {
	_, h, _ := hostFixture(t, oneHostCapacity(), 0)
	memory := mustOpen(t)
	if candidate, err := memory.NewHostAdmission(context.Background(), h.policy, 0); err == nil {
		candidate.Close()
		t.Fatal("in-memory database accepted for durable admission")
	}
	var count int
	if err := memory.conn.QueryRow(`SELECT COUNT(*) FROM execution_hosts`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("memory database registered host: count=%d err=%v", count, err)
	}
}

func TestHostAdmissionRejectsCopiedDatabaseIdentity(t *testing.T) {
	db, h, path := hostFixture(t, oneHostCapacity(), 0)
	// Checkpoint the generated database so its copy contains the registered policy.
	if _, err := db.conn.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	copyPath := path + "-copy"
	if err := os.WriteFile(copyPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	copied, err := Open(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer copied.Close()
	if authority, err := copied.NewHostAdmission(context.Background(), h.policy, 0); !errors.Is(err, ErrHostPolicy) {
		if authority != nil {
			authority.Close()
		}
		t.Fatal(err)
	}
	alias := path + "-alias"
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := hostDatabaseIdentity(alias); err == nil {
		t.Fatal("aliased database identity accepted")
	}
}
