package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/intelligence"
)

func TestIntelligenceHistoryAndTenantCustody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, Type: easm.AssetIPAddress, IPAddress: "203.0.113.42", Value: "203.0.113.42"})
	if err != nil {
		t.Fatal(err)
	}
	meta, created, err := db.SnapshotEASM(ctx, 1, id, "operator")
	if err != nil || !created {
		t.Fatal(err)
	}
	if _, _, err = db.SnapshotEASM(ctx, 2, id, "other"); !errors.Is(err, intelligence.ErrNotFound) {
		t.Fatal("cross-tenant source access", err)
	}
	if _, err = db.EASMIntelligence(ctx, 2, id, ""); !errors.Is(err, intelligence.ErrNotFound) {
		t.Fatal("cross-tenant graph access", err)
	}
	second, created, err := db.SnapshotEASM(ctx, 1, id, "operator")
	if err != nil || created || second.ID != meta.ID || !second.ImportedAt.Equal(meta.ImportedAt) {
		t.Fatal("duplicate snapshot", err)
	}
	if _, err = db.conn.Exec(`UPDATE external_assets SET ip_address='198.51.100.57' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if _, created, err = db.SnapshotEASM(ctx, 1, id, "operator"); err != nil || !created {
		t.Fatal(err)
	}
	g, err := db.EASMIntelligence(ctx, 1, id, "")
	if err != nil || len(g.Snapshots) != 2 || len(g.Observations) != 2 {
		t.Fatal("missing history", err)
	}
	old, err := db.EASMIntelligence(ctx, 1, id, meta.ID)
	if err != nil || len(old.Observations) != 1 {
		t.Fatal("snapshot filter", err)
	}
	if _, err = db.conn.Exec(`UPDATE intelligence_snapshots SET actor='changed'`); err == nil {
		t.Fatal("mutable snapshot")
	}
	var events int
	if err = db.conn.QueryRow(`SELECT count(*) FROM audit_events WHERE action='intelligence.snapshot' AND tenant_id=1`).Scan(&events); err != nil || events != 2 {
		t.Fatal("incorrect audit count", events, err)
	}
	if err = db.DeleteExternalAsset(id, 1); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	g, err = db.EASMIntelligence(ctx, 1, id, "")
	if err != nil || len(g.Snapshots) != 2 {
		t.Fatal("history lost on source deletion/reopen", err)
	}
}

// Two independently opened handles do not share upsertMu. Contention may return
// an error; every success must describe committed custody, never a lost write.
func TestIntelligenceIndependentHandles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	id, err := a.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, IPAddress: "203.0.113.42"})
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		meta    intelligence.SnapshotMeta
		created bool
		err     error
	}
	for round := 0; round < 8; round++ {
		if _, err := a.conn.Exec(`UPDATE external_assets SET version=? WHERE id=?`, fmt.Sprint(round), id); err != nil {
			t.Fatal(err)
		}
		start, results := make(chan struct{}), make(chan result, 2)
		for _, db := range []*DB{a, b} {
			go func(db *DB) {
				<-start
				m, c, e := db.SnapshotEASM(context.Background(), 1, id, "synthetic")
				results <- result{m, c, e}
			}(db)
		}
		close(start)
		created := 0
		for range 2 {
			r := <-results
			if r.err != nil {
				if r.created {
					t.Fatal("failed snapshot claims creation", r.err)
				}
				t.Logf("honest contention error: %v", r.err)
				continue
			}
			if r.created {
				created++
			}
			g, err := b.EASMIntelligence(context.Background(), 1, id, r.meta.ID)
			if err != nil || len(g.Snapshots) != 1 {
				t.Fatal("success without committed snapshot", err)
			}
		}
		if created != 1 {
			t.Fatalf("created = %d, want 1", created)
		}
		if _, c, err := b.SnapshotEASM(context.Background(), 1, id, "synthetic"); err != nil || c {
			t.Fatal("retry not deduplicated", err)
		}
	}
	var snapshots, audits int
	if err := a.conn.QueryRow(`SELECT count(*) FROM intelligence_snapshots`).Scan(&snapshots); err != nil {
		t.Fatal(err)
	}
	if err := a.conn.QueryRow(`SELECT count(*) FROM audit_events WHERE action='intelligence.snapshot'`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if snapshots != 8 || audits != 8 {
		t.Fatalf("snapshots/audits = %d/%d", snapshots, audits)
	}
}

func TestIntelligenceCommitFailureIsNotCreated(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "core.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id, err := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, IPAddress: "203.0.113.42"})
	if err != nil {
		t.Fatal(err)
	}
	// Deferred FK failure occurs at COMMIT, after both INSERT statements succeed.
	_, err = db.conn.Exec(`CREATE TABLE test_parent(id INTEGER PRIMARY KEY);
CREATE TABLE test_deferred(id INTEGER REFERENCES test_parent(id) DEFERRABLE INITIALLY DEFERRED);
CREATE TRIGGER test_commit_failure AFTER INSERT ON intelligence_snapshots BEGIN INSERT INTO test_deferred VALUES(1); END;`)
	if err != nil {
		t.Fatal(err)
	}
	_, created, err := db.SnapshotEASM(context.Background(), 1, id, "synthetic")
	if err == nil || created {
		t.Fatalf("commit failure reported created=%v, err=%v", created, err)
	}
	for _, table := range []string{"intelligence_snapshots", "audit_events", "test_deferred"} {
		var n int
		if err := db.conn.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s retained %d rows: %v", table, n, err)
		}
	}
}

func TestIntelligenceAuditFailureRollsBack(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "core.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id, err := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, IPAddress: "203.0.113.42"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.conn.Exec(`CREATE TRIGGER test_audit_rejection BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'test audit unavailable'); END;`)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = db.SnapshotEASM(context.Background(), 1, id, "operator"); err == nil {
		t.Fatal("ignored failed audit")
	}
	var count int
	if err = db.conn.QueryRow(`SELECT count(*) FROM intelligence_snapshots`).Scan(&count); err != nil || count != 0 {
		t.Fatal("partial snapshot committed", err)
	}
}

func TestIntelligenceMigrationPreservesV36(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// Use the actual previous migrations, without editing a real database.
	db := &DB{conn: conn}
	if _, err = conn.Exec(`CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,applied_at DATETIME DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations {
		if m.version >= 37 {
			break
		}
		if _, err = conn.Exec(m.sql); err != nil {
			t.Fatalf("v%d: %v", m.version, err)
		}
		if _, err = conn.Exec(`INSERT INTO schema_migrations(version) VALUES(?)`, m.version); err != nil {
			t.Fatal(err)
		}
	}
	id, err := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, Value: "keep.example.test", Type: easm.AssetSubdomain, LastSeen: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if err = conn.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a, err := db.GetExternalAsset(id, 1)
	if err != nil || a == nil || a.Value != "keep.example.test" {
		t.Fatal("migration lost legacy asset", err)
	}
	v, err := db.SchemaVersion()
	if err != nil || v != LatestSchemaVersion() {
		t.Fatal("migration version", v, err)
	}
}

func TestIntelligenceSnapshotLimit(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "core.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id, err := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, IPAddress: "203.0.113.42"})
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 17; n++ {
		_, err = db.conn.Exec(`UPDATE external_assets SET version=? WHERE id=?`, n, id)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = db.SnapshotEASM(context.Background(), 1, id, "operator")
		if n < 16 && err != nil {
			t.Fatal(err)
		}
		if n == 16 && !errors.Is(err, intelligence.ErrBudget) {
			t.Fatal("limit not enforced", err)
		}
	}
	if _, err = db.conn.Exec(`UPDATE external_assets SET version='15' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if _, created, err := db.SnapshotEASM(context.Background(), 1, id, "operator"); err != nil || created {
		t.Fatal("duplicate at capacity rejected", err)
	}
}

func TestIntelligenceTenantCapacityAndCancellation(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "core.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id, err := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, IPAddress: "203.0.113.42"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, created, err := db.SnapshotEASM(ctx, 1, id, "operator"); !errors.Is(err, context.Canceled) || created {
		t.Fatal("cancellation ignored", err)
	}
	// Fill only synthetic snapshot rows to test the tenant-wide budget separately.
	_, err = db.conn.Exec(`WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<256) INSERT INTO intelligence_snapshots SELECT 1,100+x,'snapshot','source','2026-09-23','synthetic','{}' FROM n`)
	if err != nil {
		t.Fatal(err)
	}
	if _, created, err := db.SnapshotEASM(context.Background(), 1, id, "operator"); !errors.Is(err, intelligence.ErrBudget) || created {
		t.Fatal("tenant capacity not enforced", err)
	}
	var n int
	if err := db.conn.QueryRow(`SELECT count(*) FROM audit_events`).Scan(&n); err != nil || n != 0 {
		t.Fatal("failed captures audited as custody", n, err)
	}
}
