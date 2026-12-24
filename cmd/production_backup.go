package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/saintzeroday/zds-core/backup"
	"github.com/saintzeroday/zds-core/datasec"
	"github.com/spf13/cobra"
)

func addProductionBackupCommands(c *cobra.Command) {
	b := &cobra.Command{Use: "backup", Short: "Encrypt a verified portable custody backup (no signing keys)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		config, _ := cmd.Flags().GetString("config")
		root, e := stagingRoot(config)
		if e != nil {
			return e
		}
		cfg, e := loadStagingConfig(config)
		if e != nil {
			return e
		}
		unlock, e := lockStaging(root)
		if e != nil {
			return e
		}
		defer unlock()
		keyPath, _ := cmd.Flags().GetString("key-file")
		key, e := stagingPrivate(keyPath, 32)
		if e != nil || len(key) != 32 {
			return stagingDenied()
		}
		raw, pins, e := prepareStagingExport(root, cfg, false)
		if e != nil {
			return e
		}
		pinRaw, e := json.Marshal(pins)
		if e != nil || verifyStagingExport(raw, pinRaw) != nil {
			return stagingDenied()
		}
		now := time.Now()
		record, e := datasec.Govern(1, "evidence", raw, now)
		if e != nil {
			return e
		}
		sealed, e := backup.SealArchive(backup.Archive{Version: "zds-backup-v1", TenantID: 1, CreatedAt: now.Unix(), ExpiresAt: now.Add(30 * 24 * time.Hour).Unix(), Entries: []backup.ArchiveEntry{{Name: "evidence.json", Record: record, Data: raw}}}, key, now)
		if e != nil {
			return e
		}
		out, _ := cmd.Flags().GetString("output")
		if !filepath.IsAbs(out) {
			return stagingDenied()
		}
		f, e := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(sealed)
		if e == nil {
			e = f.Sync()
		}
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
		if e = syncProductionDirectory(filepath.Dir(out)); e != nil {
			return e
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"backup_sha256": stagingHash(sealed), "tenant_id": 1, "entries": 1, "restore_mode": "offline-evidence-only"})
	}}
	for _, name := range []string{"config", "key-file", "output"} {
		b.Flags().String(name, "", "private absolute "+name+" path")
	}
	c.AddCommand(b)
	r := &cobra.Command{Use: "restore-evidence", Short: "Restore verified custody to an empty offline directory", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		keyPath, _ := cmd.Flags().GetString("key-file")
		key, e := stagingPrivate(keyPath, 32)
		if e != nil {
			return e
		}
		file, _ := cmd.Flags().GetString("archive")
		raw, e := stagingPrivate(file, backup.MaxArchiveBytes)
		if e != nil {
			return e
		}
		tenant, _ := cmd.Flags().GetInt64("tenant")
		a, e := backup.OpenArchive(raw, key, tenant, time.Now())
		if e != nil || tenant != 1 || len(a.Entries) != 1 || a.Entries[0].Name != "evidence.json" {
			return stagingDenied()
		}
		pinPath, _ := cmd.Flags().GetString("pins")
		pins, e := stagingPrivate(pinPath, 1<<20)
		if e != nil || verifyStagingExport(a.Entries[0].Data, pins) != nil {
			return stagingDenied()
		}
		dir, _ := cmd.Flags().GetString("dir")
		if !filepath.IsAbs(dir) {
			return stagingDenied()
		}
		resolved, e := filepath.EvalSymlinks(filepath.Dir(dir))
		if e != nil || resolved != filepath.Dir(dir) {
			return stagingDenied()
		}
		if e = os.Mkdir(dir, 0700); e != nil {
			return e
		}
		if e = syncProductionDirectory(filepath.Dir(dir)); e != nil {
			return e
		}
		// Fresh destination only; verification precedes creation. A killed write
		// leaves an explicitly incomplete directory, never a serving instance.
		if e = stagingWriteBytes(filepath.Join(dir, "evidence.json"), a.Entries[0].Data); e != nil {
			return e
		}
		if e = stagingWrite(filepath.Join(dir, "RESTORED.json"), map[string]any{"version": "offline-evidence-restore-v1", "tenant_id": tenant, "sha256": a.Entries[0].Record.SHA256, "runtime_enabled": false}); e != nil {
			return e
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]bool{"verified": true, "runtime_enabled": false})
	}}
	for _, name := range []string{"key-file", "archive", "pins", "dir"} {
		r.Flags().String(name, "", "private absolute "+name+" path")
	}
	r.Flags().Int64("tenant", 0, "independently authorized tenant")
	c.AddCommand(r)
}

func syncProductionDirectory(path string) error {
	d, e := os.Open(path)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
