package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/store"
)

func TestIOCBlocklist_OfflineRepeatedImportQuarantine(t *testing.T) {
	tmp := t.TempDir()
	fixture := filepath.Join(tmp, "blocklist.txt")
	if err := os.WriteFile(fixture, []byte("127.0.0.1\n::ffff:127.0.0.1\n172.0.0.0/11\n8.8.8.8\ninvalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousDB := dbPath
	dbPath = filepath.Join(tmp, "test.db")
	t.Cleanup(func() { dbPath = previousDB })
	for name, value := range map[string]string{"source": "test", "file": fixture, "url": ""} {
		flag := iocSyncBlocklistCmd.Flags().Lookup(name)
		previousValue, previousChanged := flag.Value.String(), flag.Changed
		t.Cleanup(func() { _ = flag.Value.Set(previousValue); flag.Changed = previousChanged })
		if err := iocSyncBlocklistCmd.Flags().Set(name, value); err != nil {
			t.Fatal(err)
		}
	}
	for pass := 1; pass <= 2; pass++ {
		iocSyncBlocklistCmd.Run(iocSyncBlocklistCmd, nil)
		db, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		iocs, err := db.ListIOCsByType("ip")
		db.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(iocs) != 3 {
			t.Fatalf("import %d stored %d IOCs, want 3", pass, len(iocs))
		}
		for _, ioc := range iocs {
			wantActive := ioc.Value == "8.8.8.8"
			if ioc.Active != wantActive || strings.Contains(ioc.Tags, "quarantined") == wantActive {
				t.Errorf("import %d IOC %s active=%v tags=%q, want active=%v", pass, ioc.Value, ioc.Active, ioc.Tags, wantActive)
			}
		}
	}
}
