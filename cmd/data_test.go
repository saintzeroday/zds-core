package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
)

func seedDataDir(t *testing.T, dir string) string {
	t.Helper()
	dbFile := filepath.Join(dir, dbFileName)
	db, err := store.Open(dbFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.InsertTenant(&model.Tenant{Name: "Keep", Slug: "keep"}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	anchor, err := chain.Open(filepath.Join(dir, "zds-chain"))
	if err != nil {
		t.Fatal(err)
	}
	if err := anchor.Append("rec-1", chain.RecordAudit, chain.Hash([]byte("x")), "org", 1); err != nil {
		t.Fatal(err)
	}
	if c, ok := anchor.(interface{ Close() error }); ok {
		c.Close()
	}
	if err := os.WriteFile(filepath.Join(dir, apiKeyFileName), []byte("k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "runs", "scan1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "runs", "scan1", "out.xml"), []byte("<x/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dbFile
}

func TestMigrateDataDir(t *testing.T) {
	src := t.TempDir()
	srcDB := seedDataDir(t, src)
	dst := filepath.Join(t.TempDir(), "new")

	got, err := migrateDataDir(srcDB, dst)
	if err != nil {
		t.Fatalf("migrateDataDir() error = %v", err)
	}
	if got != filepath.Join(dst, dbFileName) {
		t.Errorf("migrateDataDir() = %q, want %q", got, filepath.Join(dst, dbFileName))
	}

	db, err := store.Open(got)
	if err != nil {
		t.Fatalf("opening migrated db: %v", err)
	}
	tn, err := db.GetTenantBySlug("keep")
	db.Close()
	if err != nil || tn == nil {
		t.Errorf("migrated db missing tenant: %v", err)
	}
	for _, p := range []string{apiKeyFileName, "zds-chain", filepath.Join("runs", "scan1", "out.xml")} {
		if _, err := os.Stat(filepath.Join(dst, p)); err != nil {
			t.Errorf("migrated %s missing: %v", p, err)
		}
	}
	if _, err := os.Stat(srcDB); err != nil {
		t.Errorf("source database removed: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(got)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("migrated db mode = %o, want 600", fi.Mode().Perm())
		}
	}
}

func TestMigrateDataDirRefusesOverwrite(t *testing.T) {
	src := t.TempDir()
	srcDB := seedDataDir(t, src)
	dst := t.TempDir()
	if err := os.WriteFile(filepath.Join(dst, dbFileName), []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := migrateDataDir(srcDB, dst); err == nil {
		t.Error("migrateDataDir() over an existing database error = nil, want refusal")
	}
	if _, err := migrateDataDir(srcDB, src); err == nil {
		t.Error("migrateDataDir() onto its own directory error = nil, want refusal")
	}
}
