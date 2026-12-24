package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestM365EvidenceMigrationPreservesLegacyRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations {
		if m.version >= 35 {
			break
		}
		if _, err := conn.Exec(m.sql); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(`INSERT INTO schema_migrations(version) VALUES(?)`, m.version); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Exec(`INSERT INTO m365_scan_results(tenant_id,azure_tenant_id,overall_score,category_scores,total_checks,passed_checks,failed_checks,results_json,scanned_at) VALUES(1,'synthetic',-1,'{}',18,0,0,'[]',CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	for i := 0; i < 2; i++ {
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		row, err := db.GetM365ScanResult(1, 1)
		db.Close()
		if err != nil {
			t.Fatal(err)
		}
		if row.EvidenceSource != "" || row.EvidenceCollectedAt != "" || row.NotAssessedChecks != 18 || row.AzureTenantID != "synthetic" {
			t.Fatal("migration changed legacy evidence")
		}
	}
}
