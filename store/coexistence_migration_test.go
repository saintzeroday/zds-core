package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The intelligence service is deliberately absent from this candidate. These
// checks exercise its actual SQL contract, not its HTTP or graph accessors.
func TestMigrationIntelligenceAuthorityCoexistence(t *testing.T) {
	for _, prior := range []int{0, 36, 37, 38} {
		t.Run(fmt.Sprintf("prior_%d", prior), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "coexistence.db")
			var before map[string]string
			var authority []*syntheticTest
			if prior != 0 {
				db := priorCoexistenceDB(t, path, prior)
				if prior == 37 {
					insertCoexistenceGraphs(t, db)
				}
				if prior == 38 {
					// Rehearse the existing repair lineage: 38 present, 37 absent.
					authority = coexistenceAuthority(t, db, path)
				}
				before = coexistenceRows(t, db)
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			db := openSynthetic(t, path)
			after := coexistenceRows(t, db)
			for table, rows := range before {
				if table != "schema_migrations" && table != "sqlite_master" && after[table] != rows {
					t.Fatalf("upgrade changed %s", table)
				}
			}
			// Existing migration timestamps must not be rewritten during upgrade.
			if prior != 0 {
				want := prior
				if prior == 38 {
					want = 37
				}
				if n := scalarSynthetic(t, db, `SELECT count(*) FROM schema_migrations WHERE applied_at='2026-09-16 00:00:00'`); n != int64(want) {
					t.Fatalf("preserved migration stamps = %d, want %d", n, want)
				}
			}
			if prior != 37 {
				insertCoexistenceGraphs(t, db)
			}
			if prior != 38 {
				authority = coexistenceAuthority(t, db, path)
			}
			for _, s := range authority {
				s.db = db
				s.p, s.reviewer, s.agent = handlesSynthetic(t, db, s.f)
				balanceSynthetic(t, s, 0, 1)
			}
			checkCoexistenceSchema(t, db)
			checkCoexistenceGraphs(t, db)
			stable := coexistenceRows(t, db)
			for reopen := 0; reopen < 2; reopen++ {
				if err := db.migrate(); err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
				db = openSynthetic(t, path)
				checkCoexistenceSchema(t, db)
				checkCoexistenceGraphs(t, db)
				if got := coexistenceRows(t, db); !reflect.DeepEqual(got, stable) {
					t.Fatal("migration/reopen changed schema or persisted rows")
				}
			}
			// Same IDs in both tenants remain independently usable after upgrade/reopen.
			for _, s := range authority {
				s.db = db
				s.p, s.reviewer, s.agent = handlesSynthetic(t, db, s.f)
				retry := allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
				if retry.AuditID != scalarSynthetic(t, db, `SELECT audit_id FROM synthetic_results WHERE tenant_id=? AND operation='reserve' AND request_key=?`, s.f.TenantID, s.req.Key) {
					t.Fatal("retry changed reservation receipt")
				}
				balanceSynthetic(t, s, 0, 1)
			}
			allowSynthetic(t)(authority[0].agent.Settle(syntheticContext, "finish", authority[0].req, 1))
			balanceSynthetic(t, authority[0], 1, 0)
			balanceSynthetic(t, authority[1], 0, 1)
			denySynthetic(t)(authority[1].agent.Reserve(syntheticContext, authority[0].req))
			allowSynthetic(t)(authority[1].agent.Release(syntheticContext, "finish", authority[1].req))
			balanceSynthetic(t, authority[0], 1, 0)
			balanceSynthetic(t, authority[1], 0, 0)
			checkCoexistenceGraphs(t, db)
			if n := scalarSynthetic(t, db, `SELECT count(*) FROM synthetic_results r LEFT JOIN audit_events a ON r.audit_id=a.id WHERE a.id IS NULL OR a.tenant_id!=r.tenant_id OR a.resource!='synthetic_authority'`); n != 0 {
				t.Fatalf("invalid authority audit links: %d", n)
			}
		})
	}
}

func priorCoexistenceDB(t *testing.T, path string, prior int) *DB {
	t.Helper()
	conn, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(on)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Exec(`CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations {
		if m.version > prior || (prior == 38 && m.version == 37) {
			continue
		}
		tx, err := conn.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(m.sql); err != nil {
			tx.Rollback()
			t.Fatalf("prior migration %d: %v", m.version, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version,applied_at) VALUES(?,'2026-09-16 00:00:00')`, m.version); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	return &DB{conn: conn}
}

func coexistenceAuthority(t *testing.T, db *DB, path string) []*syntheticTest {
	t.Helper()
	if _, err := db.conn.Exec(`INSERT OR IGNORE INTO tenants(id,name,slug) VALUES(2,'synthetic two','synthetic-two')`); err != nil {
		t.Fatal(err)
	}
	var result []*syntheticTest
	for _, tenant := range []int64{1, 2} {
		s := setupSyntheticDB(t, true, 10, db, path, tenant)
		s.req.ApprovalID = "approval-1"
		allowSynthetic(t)(s.reviewer.Approve(syntheticContext, s.req, s.grant.ExpiresAt))
		allowSynthetic(t)(s.agent.Reserve(syntheticContext, s.req))
		result = append(result, s)
	}
	return result
}

func coexistenceGraph(tenant int64) string {
	// Representative graph JSON follows the read-only intelligence Graph shape.
	return fmt.Sprintf(`{"source_asset_id":7,"snapshots":[{"id":"snapshot-1","asset_id":7,"source_hash":"same-source","imported_at":"2026-09-16T00:00:00Z"}],"entities":[{"id":"entity-1","kind":"domain","value":"tenant-%d.example.test"}],"evidence":[{"id":"evidence-1","provider":"synthetic","source":"fixture","hash":"same-source","parser_version":"zds-intelligence/1","synthetic":true}],"observations":[{"id":"observation-1","evidence_id":"evidence-1","provider":"synthetic"}]}`, tenant)
}

func insertCoexistenceGraphs(t *testing.T, db *DB) {
	t.Helper()
	if _, err := db.conn.Exec(`INSERT OR IGNORE INTO tenants(id,name,slug) VALUES(2,'synthetic two','synthetic-two')`); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []int64{1, 2} {
		if _, err := db.conn.Exec(`INSERT INTO intelligence_snapshots(tenant_id,asset_id,id,source_hash,imported_at,actor,graph_json) VALUES(?,7,'snapshot-1','same-source','2026-09-16T00:00:00Z','synthetic-owner',?)`, tenant, coexistenceGraph(tenant)); err != nil {
			t.Fatal(err)
		}
	}
}

func checkCoexistenceGraphs(t *testing.T, db *DB) {
	t.Helper()
	for _, tenant := range []int64{1, 2} {
		var graph string
		if err := db.conn.QueryRow(`SELECT graph_json FROM intelligence_snapshots WHERE tenant_id=? AND asset_id=7 AND id='snapshot-1'`, tenant).Scan(&graph); err != nil {
			t.Fatal(err)
		}
		if graph != coexistenceGraph(tenant) || !json.Valid([]byte(graph)) {
			t.Fatalf("tenant %d graph changed", tenant)
		}
	}
	if n := scalarSynthetic(t, db, `SELECT count(*) FROM intelligence_snapshots WHERE tenant_id=3 AND asset_id=7 AND id='snapshot-1'`); n != 0 {
		t.Fatal("foreign tenant graph visible")
	}
	for _, tc := range []struct {
		name, query, constraint string
		args                    []any
	}{
		{"immutable", `UPDATE intelligence_snapshots SET graph_json='{}' WHERE tenant_id=1`, "immutable intelligence snapshot", nil},
		{"duplicate identity", `INSERT INTO intelligence_snapshots VALUES(1,7,'snapshot-1','different-source','now','synthetic','{}')`, "UNIQUE constraint failed", nil},
		{"duplicate source", `INSERT INTO intelligence_snapshots VALUES(1,7,'different-id','same-source','now','synthetic','{}')`, "UNIQUE constraint failed", nil},
		{"oversized graph", `INSERT INTO intelligence_snapshots VALUES(1,7,'large','large','now','synthetic',?)`, "CHECK constraint failed", []any{strings.Repeat("x", (2<<20)+1)}},
	} {
		if _, err := db.conn.Exec(tc.query, tc.args...); err == nil || !strings.Contains(err.Error(), tc.constraint) {
			t.Fatalf("%s: got %v, want %s", tc.name, err, tc.constraint)
		}
	}
	if n := scalarSynthetic(t, db, `SELECT count(*) FROM intelligence_snapshots`); n != 2 {
		t.Fatalf("graph rows = %d", n)
	}
}

func checkCoexistenceSchema(t *testing.T, db *DB) {
	t.Helper()
	if len(migrations) != 46 {
		t.Fatalf("registered migrations = %d", len(migrations))
	}
	for i, m := range migrations {
		if m.version != i+1 {
			t.Fatalf("migration %d has version %d", i, m.version)
		}
		if n := scalarSynthetic(t, db, `SELECT count(*) FROM schema_migrations WHERE version=?`, m.version); n != 1 {
			t.Fatalf("migration %d rows = %d", m.version, n)
		}
	}
	if n := scalarSynthetic(t, db, `SELECT count(*) FROM schema_migrations`); n != int64(LatestSchemaVersion()) {
		t.Fatalf("migration count = %d", n)
	}
	var integrity string
	if err := db.conn.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("integrity: %s %v", integrity, err)
	}
	if n := scalarSynthetic(t, db, `SELECT count(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Fatalf("foreign key violations: %d", n)
	}
}

// Capture schema, version timestamps and all graph/authority/audit/tenant rows.
// Comparing full values catches replay, loss or mutation beyond a version marker.
func coexistenceRows(t *testing.T, db *DB) map[string]string {
	t.Helper()
	result := make(map[string]string)
	for _, table := range []string{"sqlite_master", "schema_migrations", "tenants", "intelligence_snapshots", "synthetic_budgets", "synthetic_grants", "synthetic_approvals", "synthetic_reservations", "synthetic_results", "audit_events"} {
		if table != "sqlite_master" && scalarSynthetic(t, db, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, table) == 0 {
			continue
		}
		rows, err := db.conn.Query(`SELECT * FROM ` + table + ` ORDER BY rowid`)
		if err != nil {
			t.Fatal(err)
		}
		columns, err := rows.Columns()
		if err != nil {
			rows.Close()
			t.Fatal(err)
		}
		var values [][]any
		for rows.Next() {
			row := make([]any, len(columns))
			ptr := make([]any, len(columns))
			for i := range row {
				ptr[i] = &row[i]
			}
			if err := rows.Scan(ptr...); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			values = append(values, row)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		rows.Close()
		data, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		result[table] = string(data)
	}
	return result
}
