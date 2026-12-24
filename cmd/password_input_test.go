package cmd

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/scanner"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

func passwordCommandFixture() *cobra.Command {
	c := &cobra.Command{}
	c.Flags().String("password", "", "")
	c.Flags().String("password-env", "", "")
	return c
}

func TestPasswordEnvironmentInput(t *testing.T) {
	const envName = "ZDS_UNIT_TEST_PASSWORD_INPUT"
	const synthetic = "synthetic-only-!$ with spaces"
	t.Setenv(envName, synthetic)
	for _, test := range []struct {
		name     string
		flags    map[string]string
		required bool
		want     string
		fails    bool
	}{
		{"env", map[string]string{"password-env": envName}, true, synthetic, false},
		{"legacy", map[string]string{"password": synthetic}, true, synthetic, false},
		{"optional", nil, false, "", false},
		{"missing", nil, true, "", true},
		{"both", map[string]string{"password": synthetic, "password-env": envName}, true, "", true},
		{"explicit_empty_legacy_and_env", map[string]string{"password": "", "password-env": envName}, true, "", true},
		{"empty_env_name", map[string]string{"password-env": ""}, true, "", true},
		{"invalid_name", map[string]string{"password-env": "BAD=" + synthetic}, true, "", true},
		{"unset", map[string]string{"password-env": "ZDS_UNIT_TEST_PASSWORD_ABSENT_93BE"}, true, "", true},
		{"explicit_empty_optional", map[string]string{"password": ""}, false, "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := passwordCommandFixture()
			for k, v := range test.flags {
				if err := c.Flags().Set(k, v); err != nil {
					t.Fatal(err)
				}
			}
			got, err := resolveCommandPassword(c, test.required)
			if (err != nil) != test.fails || got != test.want {
				t.Fatalf("unexpected resolution state, error=%v", err)
			}
			if err != nil && strings.Contains(err.Error(), synthetic) {
				t.Fatal("credential leaked in error")
			}
			if _, ok := test.flags["password"]; !ok {
				value, _ := c.Flags().GetString("password")
				if value != "" {
					t.Fatal("environment value copied into flags")
				}
			}
		})
	}
	t.Setenv(envName, "")
	c := passwordCommandFixture()
	_ = c.Flags().Set("password-env", envName)
	if _, err := resolveCommandPassword(c, true); err == nil {
		t.Fatal("empty environment accepted")
	}
	for _, name := range []string{"9BAD", "BAD-NAME", "BAD NAME", "é", strings.Repeat("A", 129)} {
		if validPasswordEnvironmentName(name) {
			t.Fatal("invalid name accepted")
		}
	}
}

func TestCredentialCommandsRejectBeforeNetworkOrDatabase(t *testing.T) {
	for _, command := range []*cobra.Command{adScanCmd, internalEnrichCmd, pipelineCmd} {
		t.Run(command.Name(), func(t *testing.T) {
			flags := map[string]string{"password-env": "INVALID=NAME", "user": "synthetic-user"}
			if command == adScanCmd {
				flags["server"] = "must-not-connect.invalid"
				flags["base-dn"] = "DC=synthetic"
			} else {
				flags["target"] = "must-not-connect.invalid"
			}
			if command == pipelineCmd {
				flags["context"] = "internal"
			}
			scopedCommandFixture(t, command, flags)
			if err := command.RunE(command, nil); err == nil || !strings.Contains(err.Error(), "environment variable name") {
				t.Fatalf("credential rejection lost: %v", err)
			}
			if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
				t.Fatal("database accessed before credential validation")
			}
		})
	}
}

func TestADPasswordEnvironmentSatisfiesRequiredFlagsAndMissingTenantFails(t *testing.T) {
	t.Setenv("ZDS_UNIT_AD_PASSWORD", "synthetic-only")
	scopedCommandFixture(t, adScanCmd, map[string]string{"password-env": "ZDS_UNIT_AD_PASSWORD", "server": "must-not-connect.invalid", "user": "synthetic-user", "base-dn": "DC=synthetic", "tenant": "missing-synthetic-tenant"})
	if err := adScanCmd.ValidateRequiredFlags(); err != nil {
		t.Fatalf("legacy password still required: %v", err)
	}
	if err := runADScan(adScanCmd, nil); err == nil || !strings.Contains(err.Error(), "resolving AD tenant") {
		t.Fatalf("missing tenant did not fail before LDAP: %v", err)
	}
}

func TestADStorageFailuresPropagate(t *testing.T) {
	for _, table := range []string{"ad_scan_results", "assets", "findings"} {
		t.Run(table, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture.db")
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			conn, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			// Table comes only from the literal list above; fixture DB only.
			if _, err := conn.Exec("CREATE TRIGGER fail_fixture BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(FAIL, 'synthetic-storage-failure'); END"); err != nil {
				t.Fatal(err)
			}
			result := &scanner.ADScanResult{TotalChecks: 1, FailedChecks: 1, Results: []scanner.ADCheckResult{{CheckID: "fixture", Title: "Synthetic finding", Severity: "high", Status: "fail"}}}
			if _, err := storeADScanResults(db, 1, "192.0.2.1", "DC=synthetic", result); err == nil {
				t.Fatal("storage failure reported success")
			}
		})
	}
}

func TestADStorageReturnsPersistedIdentityAndReusesAsset(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "fixture.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	first, err := getOrCreateADAsset(db, "192.0.2.1", 1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := getOrCreateADAsset(db, "192.0.2.1", 1)
	if err != nil || first != second {
		t.Fatal("AD asset duplicated")
	}
	result, err := storeADScanResults(db, 1, "192.0.2.1", "DC=synthetic", &scanner.ADScanResult{TotalChecks: 1, FailedChecks: 1, Results: []scanner.ADCheckResult{{CheckID: "fixture", Title: "Synthetic finding", Severity: "high", Status: "fail"}}})
	if err != nil || result.ID <= 0 {
		t.Fatalf("missing stored identity: %v", err)
	}
	rows, err := db.ListFindingsByTenant(1)
	if err != nil || len(rows) != 1 || rows[0].AssetID != first {
		t.Fatalf("missing unified finding: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := getOrCreateADAsset(db, "192.0.2.1", 1); err == nil {
		t.Fatal("closed database error hidden")
	}
}

func TestSoftwareInventoryStorageFailurePropagates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inventory.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Exec("CREATE TRIGGER fail_inventory BEFORE INSERT ON software BEGIN SELECT RAISE(FAIL, 'synthetic-storage-failure'); END"); err != nil {
		t.Fatal(err)
	}
	if count, err := storeSoftwareFromPrograms(db, []scanner.InstalledProgram{{DisplayName: "Synthetic program"}}, 1); err == nil || count != 0 {
		t.Fatalf("inventory failure hidden: count=%d err=%v", count, err)
	}
}
