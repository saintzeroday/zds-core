package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/pkg/execution"
)

var (
	ErrHostPolicy       = errors.New("host admission policy mismatch")
	ErrReservationOwned = errors.New("host reservation still owned")
	ErrRecoveryRequired = errors.New("host reservation requires verified recovery")
)

// HostAdmissionPolicy is trusted operator wiring for one physical host. Every
// cooperating controller must share the same Core DB, host ID, authority ID and
// private lock directory. These identifiers do not authenticate a remote host.
// Policy cannot be widened by reopening an existing host with different values.
type HostAdmissionPolicy struct {
	HostID        string
	AuthorityID   string
	LockDirectory string
	Capacity      execution.Capacity
}

// HostAdmission uses the existing Core SQLite store. It owns no service or
// background worker. MaxWait bounds explicit synchronous backpressure (0..30s).
// Resource enforcement still belongs to the isolated backend/cgroups.
type HostAdmission struct {
	db           *DB
	policy       HostAdmissionPolicy
	root         *os.Root
	maxWait      time.Duration
	lockIdentity string
}

// HostReservation identifies retained capacity and the exact persisted request.
// An empty Environment means Create was never permitted by Manager.
type HostReservation struct {
	ID                string
	HostID            string
	AuthorityID       string
	TenantID          int64
	TaskID            string
	RequestDigest     string
	Resources         execution.Capacity
	Environment       execution.ExecutionEnvironment
	CreatedAt         string
	IdentityConfirmed bool
}

// HostEnvironmentReconciler is a trusted runtime capability, never worker data.
// Success must establish that the exact bound environment and all resource-
// bearing descendants are destroyed, and fence any pending control operation
// that could recreate/start them later. A dead PID, expired heartbeat, elapsed
// timeout, or a single absence observation is insufficient. Unqualified runtimes
// must return an error; admission retains capacity on all uncertainty.
type HostEnvironmentReconciler interface {
	ReconcileHostEnvironment(context.Context, HostReservation) error
}

func admissionID(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return s != "." && s != ".."
}

// NewHostAdmission pins immutable host policy in the existing store. The caller
// must supply an already-created owner-only lock directory. Host policy is
// global across tenants because physical host capacity is shared.
func (db *DB) NewHostAdmission(ctx context.Context, p HostAdmissionPolicy, maxWait time.Duration) (*HostAdmission, error) {
	if db == nil || !admissionID(p.HostID) || !admissionID(p.AuthorityID) || maxWait < 0 || maxWait > 30*time.Second {
		return nil, fmt.Errorf("invalid host admission policy")
	}
	if _, err := execution.NewResourcePool(p.Capacity); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(p.LockDirectory) || filepath.Clean(p.LockDirectory) != p.LockDirectory || len(p.LockDirectory) > 1024 {
		return nil, fmt.Errorf("invalid host lock directory")
	}
	root, err := openHostLockRoot(p.LockDirectory)
	if err != nil {
		return nil, err
	}
	lockIdentity, err := hostRootIdentity(root)
	if err != nil {
		root.Close()
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			root.Close()
		}
	}()
	conn, err := db.conn.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	rows, err := conn.QueryContext(ctx, "PRAGMA database_list")
	if err != nil {
		return nil, err
	}
	mainFile := ""
	for rows.Next() {
		var seq int
		var name, file string
		if err := rows.Scan(&seq, &name, &file); err != nil {
			rows.Close()
			return nil, err
		}
		if name == "main" {
			mainFile = file
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if mainFile == "" {
		return nil, fmt.Errorf("durable host admission requires a file-backed core database")
	}
	databaseIdentity, err := hostDatabaseIdentity(mainFile)
	if err != nil {
		return nil, err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO execution_hosts(host_id,authority_id,lock_directory,lock_identity,database_path,database_identity,cpus,memory_mib,workspace_mib,tasks) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(host_id) DO NOTHING`, p.HostID, p.AuthorityID, p.LockDirectory, lockIdentity, mainFile, databaseIdentity, p.Capacity.CPUs, p.Capacity.MemoryMiB, p.Capacity.WorkspaceMiB, p.Capacity.Tasks)
	if err != nil {
		return nil, err
	}
	var stored HostAdmissionPolicy
	var storedIdentity string
	var storedDatabase, storedDatabaseIdentity string
	err = tx.QueryRowContext(ctx, `SELECT host_id,authority_id,lock_directory,lock_identity,database_path,database_identity,cpus,memory_mib,workspace_mib,tasks FROM execution_hosts WHERE host_id=?`, p.HostID).Scan(&stored.HostID, &stored.AuthorityID, &stored.LockDirectory, &storedIdentity, &storedDatabase, &storedDatabaseIdentity, &stored.Capacity.CPUs, &stored.Capacity.MemoryMiB, &stored.Capacity.WorkspaceMiB, &stored.Capacity.Tasks)
	if err != nil {
		return nil, err
	}
	if stored != p || storedIdentity != lockIdentity || storedDatabase != mainFile || storedDatabaseIdentity != databaseIdentity {
		return nil, ErrHostPolicy
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	ok = true
	return &HostAdmission{db: db, policy: p, root: root, maxWait: maxWait, lockIdentity: lockIdentity}, nil
}

// Close closes the authority's directory handle; it never frees reservations.
// Call after all local managers/reservation handles have finished.
func (h *HostAdmission) Close() error { return h.root.Close() }

func (h *HostAdmission) Reserve(ctx context.Context, t execution.TaskSpec) (execution.ResourceReservation, error) {
	l := t.Limits
	if t.TenantID < 1 || !admissionID(t.TaskID) || l.CPUs < 1 || l.CPUs > 8 || l.MemoryMiB < 64 || l.MemoryMiB > 8192 || l.WorkspaceMiB < 1 || l.WorkspaceMiB > 1024 {
		return nil, fmt.Errorf("invalid host reservation")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Keep caller cancellation authoritative while giving internal SQLite pool
	// queueing enough headroom under burst concurrency (e.g., 32 goroutines).
	ctx, cancel := context.WithTimeout(ctx, h.maxWait+5*time.Second)
	defer cancel()
	request := execution.TaskDigest(t)
	deadline := time.Now().Add(h.maxWait)
	// Impossible requests fail immediately rather than occupying the wait budget.
	max := h.policy.Capacity
	if l.CPUs > max.CPUs || l.MemoryMiB > max.MemoryMiB || l.WorkspaceMiB > max.WorkspaceMiB {
		return nil, execution.ErrCapacity
	}
	for {
		lease, err := h.tryReserve(ctx, t, request)
		if err == nil || !errors.Is(err, execution.ErrCapacity) {
			return lease, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, execution.ErrCapacity
		}
		if remaining > 20*time.Millisecond {
			remaining = 20 * time.Millisecond
		}
		timer := time.NewTimer(remaining)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (h *HostAdmission) tryReserve(ctx context.Context, t execution.TaskSpec, request string) (*hostReservation, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(nonce[:])
	lock, err := hostOwnerLock(h.root, id, true)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			h.root.Remove(id)
			lock.Close()
		}
	}()
	fileIdentity, err := hostFileIdentity(lock)
	if err != nil {
		return nil, err
	}
	p, l := h.policy, t.Limits
	// This single conditional INSERT takes SQLite's writer lock before checking
	// aggregate usage. No read-then-write transaction or process-local mutex can
	// admit two independent processes against the same remaining capacity.
	conn, err := h.db.conn.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// SQLite busy handlers can delay cancellation. Use this exclusive connection
	// for nonblocking writes, then restore the store's normal lock-wait policy.
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout=0"); err != nil {
		return nil, err
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), "PRAGMA busy_timeout=5000") }()
	r, err := conn.ExecContext(ctx, `INSERT INTO execution_host_reservations
	(reservation_id,lock_identity,host_id,tenant_id,task_id,request_digest,cpus,memory_mib,workspace_mib,created_at)
	SELECT ?,?,h.host_id,?,?,?,?,?,?,? FROM execution_hosts h
	WHERE h.host_id=? AND h.authority_id=? AND h.lock_directory=?
	AND h.lock_identity=? AND h.cpus=? AND h.memory_mib=? AND h.workspace_mib=? AND h.tasks=?
	AND ? <= h.cpus - COALESCE((SELECT SUM(cpus) FROM execution_host_reservations WHERE host_id=h.host_id),0)
	AND ? <= h.memory_mib - COALESCE((SELECT SUM(memory_mib) FROM execution_host_reservations WHERE host_id=h.host_id),0)
	AND ? <= h.workspace_mib - COALESCE((SELECT SUM(workspace_mib) FROM execution_host_reservations WHERE host_id=h.host_id),0)
	AND (SELECT COUNT(*) FROM execution_host_reservations WHERE host_id=h.host_id) < h.tasks`,
		id, fileIdentity, t.TenantID, t.TaskID, request, l.CPUs, l.MemoryMiB, l.WorkspaceMiB, time.Now().UTC().Format(time.RFC3339Nano), p.HostID, p.AuthorityID, p.LockDirectory, h.lockIdentity, p.Capacity.CPUs, p.Capacity.MemoryMiB, p.Capacity.WorkspaceMiB, p.Capacity.Tasks, l.CPUs, l.MemoryMiB, l.WorkspaceMiB)
	if err != nil {
		var code interface{ Code() int }
		if errors.As(err, &code) && (code.Code()&255 == 5 || code.Code()&255 == 6) {
			return nil, execution.ErrCapacity
		}
		return nil, err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n != 1 {
		return nil, execution.ErrCapacity
	}
	keep = true
	return &hostReservation{host: h, id: id, lock: lock}, nil
}

type hostReservation struct {
	mu       sync.Mutex
	host     *HostAdmission
	id       string
	lock     *os.File
	bound    bool
	released bool
}

func (r *hostReservation) BindEnvironment(ctx context.Context, e execution.ExecutionEnvironment) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lock == nil || r.released || r.bound || !admissionID(e.ID) || !admissionID(e.Backend) || len(e.Image) < 1 || len(e.Image) > 256 {
		return fmt.Errorf("invalid reservation binding")
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	v, err := r.host.db.conn.ExecContext(ctx, `UPDATE execution_host_reservations SET environment=?,environment_backend=?,environment_id=? WHERE reservation_id=? AND host_id=? AND environment=''`, string(b), e.Backend, e.ID, r.id, r.host.policy.HostID)
	if err != nil {
		return err
	}
	n, err := v.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrRecoveryRequired
	}
	r.bound = true
	return nil
}

func (r *hostReservation) ConfirmEnvironment(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lock == nil || r.released || !r.bound {
		return ErrRecoveryRequired
	}
	v, err := r.host.db.conn.ExecContext(ctx, `UPDATE execution_host_reservations SET identity_confirmed=1 WHERE reservation_id=? AND host_id=? AND environment!=''`, r.id, r.host.policy.HostID)
	if err != nil {
		return err
	}
	n, err := v.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrRecoveryRequired
	}
	return nil
}

func (r *hostReservation) Release(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released {
		return nil
	}
	if r.lock == nil {
		return ErrRecoveryRequired
	}
	_, err := r.host.db.conn.ExecContext(ctx, `DELETE FROM execution_host_reservations WHERE reservation_id=? AND host_id=?`, r.id, r.host.policy.HostID)
	if err != nil {
		return err
	}
	r.released = true
	return nil
}
func (r *hostReservation) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lock == nil {
		return nil
	}
	if r.released {
		_ = r.host.root.Remove(r.id)
	}
	err := r.lock.Close()
	r.lock = nil
	return err
}

func scanHostReservation(row interface{ Scan(...any) error }, authority string) (HostReservation, error) {
	var r HostReservation
	var environment string
	err := row.Scan(&r.ID, &r.HostID, &r.TenantID, &r.TaskID, &r.RequestDigest, &r.Resources.CPUs, &r.Resources.MemoryMiB, &r.Resources.WorkspaceMiB, &environment, &r.CreatedAt, &r.IdentityConfirmed)
	r.AuthorityID, r.Resources.Tasks = authority, 1
	if err == nil && environment != "" {
		err = json.Unmarshal([]byte(environment), &r.Environment)
		if err == nil && r.Environment.ID == "" {
			err = ErrRecoveryRequired
		}
	}
	return r, err
}

const hostReservationColumns = `reservation_id,host_id,tenant_id,task_id,request_digest,cpus,memory_mib,workspace_mib,environment,created_at,identity_confirmed`

func (h *HostAdmission) Reservations(ctx context.Context) ([]HostReservation, error) {
	rows, err := h.db.conn.QueryContext(ctx, `SELECT `+hostReservationColumns+` FROM execution_host_reservations WHERE host_id=? ORDER BY reservation_id LIMIT 4097`, h.policy.HostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HostReservation{}
	for rows.Next() {
		r, err := scanHostReservation(rows, h.policy.AuthorityID)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
		if len(out) > 4096 {
			return nil, ErrRecoveryRequired
		}
	}
	return out, rows.Err()
}

// Reconcile never steals from a live owner. The OS lock fences a crashed
// cooperative controller from issuing future work; the trusted runtime
// reconciler separately fences detached/in-flight runtime commands. Capacity
// remains charged unless both conditions and the durable delete succeed.
func (h *HostAdmission) Reconcile(ctx context.Context, id string, reconciler HostEnvironmentReconciler) error {
	if !admissionID(id) || len(id) != 32 {
		return fmt.Errorf("invalid reservation identity")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	lock, err := hostOwnerLock(h.root, id, false)
	if err != nil {
		return err
	}
	defer lock.Close()
	fileIdentity, err := hostFileIdentity(lock)
	if err != nil {
		return err
	}
	var storedIdentity string
	err = h.db.conn.QueryRowContext(ctx, `SELECT lock_identity FROM execution_host_reservations WHERE reservation_id=? AND host_id=?`, id, h.policy.HostID).Scan(&storedIdentity)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if fileIdentity != storedIdentity {
		return ErrRecoveryRequired
	}
	r, err := scanHostReservation(h.db.conn.QueryRowContext(ctx, `SELECT `+hostReservationColumns+` FROM execution_host_reservations WHERE reservation_id=? AND host_id=?`, id, h.policy.HostID), h.policy.AuthorityID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.Environment.ID != "" {
		// Exact successful Create must be durable before ordinary recovery.
		if !r.IdentityConfirmed {
			return ErrRecoveryRequired
		}
		if reconciler == nil {
			return ErrRecoveryRequired
		}
		if err := reconciler.ReconcileHostEnvironment(ctx, r); err != nil {
			return errors.Join(ErrRecoveryRequired, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := h.db.conn.ExecContext(ctx, `DELETE FROM execution_host_reservations WHERE reservation_id=? AND host_id=?`, id, h.policy.HostID); err != nil {
		return err
	}
	_ = h.root.Remove(id)
	return nil
}
