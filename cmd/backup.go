package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/saintzeroday/zds-core/backup"
	"github.com/saintzeroday/zds-core/integrity"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/secfile"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var backupCmd = &cobra.Command{
	Use:   "backup",
	Short: "Immutable evidence backup commands",
}

var backupCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create an immutable snapshot of scan results",
	Run: func(cmd *cobra.Command, args []string) {
		scanID, _ := cmd.Flags().GetInt64("scan-id")
		tenantSlug, _ := cmd.Flags().GetString("tenant")
		key, _ := cmd.Flags().GetString("key")

		if scanID == 0 {
			fmt.Fprintln(os.Stderr, "error: --scan-id is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tenantID := resolveTenantID(db, tenantSlug)
		serverKey, keySource, err := backupSigningKey(key)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}

		// Get findings for this tenant.
		findings, err := db.ListFindingsByTenant(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing findings: %v\n", err)
			os.Exit(1)
		}

		if len(findings) == 0 {
			fmt.Println("[!] No findings to back up")
			os.Exit(0)
		}

		// Serialize findings.
		data, err := json.Marshal(findings)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error serializing findings: %v\n", err)
			os.Exit(1)
		}

		// Compute merkle root.
		merkleRoot := hex.EncodeToString(integrity.HashScanRun(findings))

		// Get previous backup for hash chain.
		var prevHash string
		lastBackup, err := db.GetLastBackup(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting last backup: %v\n", err)
			os.Exit(1)
		}
		if lastBackup != nil {
			prevHash = lastBackup.ContentHash
		}

		entry := &model.BackupEntry{
			TenantID:     tenantID,
			ScanRunID:    scanID,
			BackupType:   backup.TypeScanResult,
			FindingCount: len(findings),
			DataJSON:     string(data),
			MerkleRoot:   merkleRoot,
		}

		backup.SealBackup(entry, prevHash, serverKey)

		id, err := db.InsertBackup(entry)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error inserting backup: %v\n", err)
			os.Exit(1)
		}

		// Also set the merkle root on the scan run.
		if err := db.SetScanMerkleRoot(scanID, merkleRoot); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not set merkle root on scan run: %v\n", err)
		}

		fmt.Printf("[+] Backup created: id=%d, findings=%d, merkle=%s\n", id, len(findings), merkleRoot[:16]+"...")
		fmt.Printf("    Content hash: %s\n", entry.ContentHash[:16]+"...")
		fmt.Printf("    HMAC signed: yes (key from %s)\n", keySource)
	},
}

var backupVerifyCmd = &cobra.Command{
	Use:   "verify",
	Short: "Verify backup hash-chain links and HMAC signatures",
	RunE: func(cmd *cobra.Command, _ []string) error {
		tenantSlug, _ := cmd.Flags().GetString("tenant")
		key, _ := cmd.Flags().GetString("key")

		db, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("opening database: %w", err)
		}
		defer db.Close()

		serverKey, _, err := backupSigningKey(key)
		if err != nil {
			return err
		}
		entries, err := db.ListBackups(resolveTenantID(db, tenantSlug))
		if err != nil {
			return fmt.Errorf("listing backups: %w", err)
		}
		// ListBackups returns newest first; the chain runs oldest first.
		sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })

		counts := map[string]int{}
		for i := range entries {
			status := classifyBackupSignature(&entries[i], serverKey, dbPath)
			counts[status]++
			fmt.Printf("  backup %d: %s\n", entries[i].ID, status)
		}
		if ok, brokenAt := backup.VerifyChain(entries); !ok {
			fmt.Printf("[!] hash chain broken at entry index %d\n", brokenAt)
			counts["chain-broken"]++
		}
		fmt.Printf("[*] %d backups: %d valid, %d legacy-key, %d invalid\n",
			len(entries), counts[sigValid], counts[sigLegacy], counts[sigInvalid])
		if counts[sigLegacy] > 0 {
			fmt.Println("[!] legacy-key entries were signed with a key derived from the DB path, which anyone can compute; they prove nothing. Create new backups to re-establish signed history.")
		}
		if counts[sigInvalid] > 0 || counts["chain-broken"] > 0 {
			return fmt.Errorf("backup verification failed")
		}
		return nil
	},
}

func init() {
	backupCreateCmd.Flags().Int64("scan-id", 0, "scan run ID to snapshot")
	backupCreateCmd.Flags().String("tenant", "default", "tenant slug")
	backupCreateCmd.Flags().String("key", "", "HMAC signing key (default: ZDS_BACKUP_KEY, else <data dir>/backup.key, generated on first use)")
	backupVerifyCmd.Flags().String("tenant", "default", "tenant slug")
	backupVerifyCmd.Flags().String("key", "", "HMAC signing key (same resolution as create)")

	backupCmd.AddCommand(backupCreateCmd, backupVerifyCmd)
	rootCmd.AddCommand(backupCmd)
}

const (
	backupKeyFileName = "backup.key"
	backupKeyBytes    = 32

	sigValid   = "valid"
	sigLegacy  = "legacy-key"
	sigInvalid = "invalid"
)

// backupSigningKey returns the HMAC key for backups and where it came from
// (never the value): --key, ZDS_BACKUP_KEY, then <data dir>/backup.key,
// generated with owner-only permissions on first use. A key is never
// derived from a filesystem path.
func backupSigningKey(flagKey string) (key []byte, source string, err error) {
	if flagKey != "" {
		return []byte(flagKey), "--key flag", nil
	}
	if env := os.Getenv("ZDS_BACKUP_KEY"); env != "" {
		return []byte(env), "ZDS_BACKUP_KEY", nil
	}
	path := filepath.Join(filepath.Dir(dbPath), backupKeyFileName)
	tok, created, err := secfile.ReadOrCreateToken(path, backupKeyBytes)
	if err != nil {
		return nil, "", fmt.Errorf("backup signing key %s: %w", path, err)
	}
	if created {
		fmt.Fprintf(os.Stderr, "[*] generated backup signing key at %s\n", path)
	}
	return []byte(tok), "key file " + path, nil
}

// legacyBackupKey is the predictable key older versions derived from the DB
// path. It is used only to recognize (never to trust) old signatures.
func legacyBackupKey(path string) []byte {
	h := sha256.Sum256([]byte(path))
	return h[:]
}

// classifyBackupSignature reports whether an entry verifies with the current
// key, only with the legacy predictable key, or not at all.
func classifyBackupSignature(e *model.BackupEntry, key []byte, path string) string {
	switch {
	case backup.VerifySignature(e, key):
		return sigValid
	case backup.VerifySignature(e, legacyBackupKey(path)):
		return sigLegacy
	default:
		return sigInvalid
	}
}
