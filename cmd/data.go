// data.go implements "zds-core data where" and "zds-core data migrate".
package cmd

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/pkg/secfile"
	"github.com/spf13/cobra"
)

// dataSideState lists the files and directories kept beside the database.
var dataSideState = []string{"zds-chain", "agent-ca", "tls", "runs", apiKeyFileName, backupKeyFileName}

var dataCmd = &cobra.Command{
	Use:   "data",
	Short: "Show or move where ZDS Core keeps its database and state",
}

var dataWhereCmd = &cobra.Command{
	Use:   "where",
	Short: "Print the resolved database path and how it was chosen",
	Run: func(cmd *cobra.Command, _ []string) {
		fmt.Printf("database:  %s\n", dbPath)
		fmt.Printf("data dir:  %s\n", filepath.Dir(dbPath))
		fmt.Printf("chosen by: %s\n", dbSource)
	},
}

var dataMigrateCmd = &cobra.Command{
	Use:   "migrate",
	Short: "Copy the database and all state to a new data directory (source is kept)",
	Long: `Copies the database (checkpointed, via a consistent SQLite snapshot) and the
state beside it — ledger, agent CA, TLS identity, api.key, backup.key, runs/ —
into --to, verifies the copy, and leaves the source untouched.

Stop the server first: files other than the database are copied as they are.`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		to, _ := cmd.Flags().GetString("to")
		if to == "" {
			return errors.New("--to is required")
		}
		dst, err := migrateDataDir(dbPath, to)
		if err != nil {
			return err
		}
		fmt.Printf("[+] migrated %s -> %s\n", dbPath, dst)
		fmt.Printf("[*] source kept at %s\n", dbPath)
		fmt.Printf("[*] use it with --data-dir %s or ZDS_DATA_DIR=%s\n", to, to)
		if dbSource != "" && dbSource != "platform default" {
			fmt.Printf("[!] %s was chosen by %s and still takes precedence; rename it (e.g. %s.migrated) after checking the copy\n", dbPath, dbSource, filepath.Base(dbPath))
		}
		return nil
	},
}

// migrateDataDir copies the database at srcDB and its side state into dstDir
// and verifies the result. It returns the new database path.
func migrateDataDir(srcDB, dstDir string) (string, error) {
	if _, err := os.Stat(srcDB); err != nil {
		return "", fmt.Errorf("source database: %w", err)
	}
	srcDir := filepath.Dir(srcDB)
	absSrc, _ := filepath.Abs(srcDir)
	absDst, _ := filepath.Abs(dstDir)
	if absSrc == absDst {
		return "", errors.New("--to is the current data directory")
	}
	dstDB := filepath.Join(dstDir, dbFileName)
	if _, err := os.Stat(dstDB); err == nil {
		return "", fmt.Errorf("%s already exists; refusing to overwrite", dstDB)
	}
	for _, name := range dataSideState {
		if _, err := os.Stat(filepath.Join(dstDir, name)); err == nil {
			return "", fmt.Errorf("%s already exists; refusing to overwrite", filepath.Join(dstDir, name))
		}
	}
	if err := secfile.MkdirAll(dstDir); err != nil {
		return "", fmt.Errorf("creating %s: %w", dstDir, err)
	}

	// Consistent snapshot: fold the WAL into the main file, then VACUUM INTO,
	// which reads inside a transaction.
	src, err := sql.Open("sqlite", srcDB+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return "", err
	}
	defer src.Close()
	if _, err := src.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return "", fmt.Errorf("checkpointing WAL: %w", err)
	}
	if _, err := src.Exec(`VACUUM INTO ?`, dstDB); err != nil {
		return "", fmt.Errorf("copying database: %w", err)
	}
	if err := secfile.Restrict(dstDB); err != nil {
		return "", fmt.Errorf("restricting %s: %w", dstDB, err)
	}

	for _, name := range dataSideState {
		from := filepath.Join(srcDir, name)
		if _, err := os.Stat(from); err != nil {
			continue
		}
		if err := copyTree(from, filepath.Join(dstDir, name)); err != nil {
			return "", fmt.Errorf("copying %s: %w", name, err)
		}
	}

	// Copies inherit the destination's default permissions on Windows, so
	// re-apply owner-only access to everything that holds a secret.
	for _, secret := range []string{apiKeyFileName, backupKeyFileName, "tls", "agent-ca", "zds-chain"} {
		if err := restrictTree(filepath.Join(dstDir, secret)); err != nil {
			return "", fmt.Errorf("restricting %s: %w", secret, err)
		}
	}

	if err := verifyMigratedDB(src, dstDB); err != nil {
		return "", err
	}
	if err := verifyMigratedChain(srcDir, dstDir); err != nil {
		return "", err
	}
	return dstDB, nil
}

// verifyMigratedDB checks the copy's integrity and that it is at the same
// schema version as the source.
func verifyMigratedDB(src *sql.DB, dstDB string) error {
	dst, err := sql.Open("sqlite", dstDB)
	if err != nil {
		return err
	}
	defer dst.Close()
	var integrity string
	if err := dst.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		return fmt.Errorf("copied database failed integrity check: %q %v", integrity, err)
	}
	var srcV, dstV int
	_ = src.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&srcV)
	_ = dst.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&dstV)
	if srcV != dstV {
		return fmt.Errorf("schema version mismatch after copy: source %d, copy %d", srcV, dstV)
	}
	return nil
}

// verifyMigratedChain verifies the copied ledger when the source had one.
func verifyMigratedChain(srcDir, dstDir string) error {
	if _, err := os.Stat(filepath.Join(srcDir, "zds-chain")); err != nil {
		return nil
	}
	anchor, err := chain.Open(filepath.Join(dstDir, "zds-chain"))
	if err != nil {
		return fmt.Errorf("opening copied ledger: %w", err)
	}
	if c, ok := anchor.(io.Closer); ok {
		defer c.Close()
	}
	valid, brokenAt, err := anchor.Verify()
	if err != nil {
		return fmt.Errorf("verifying copied ledger: %w", err)
	}
	if !valid {
		return fmt.Errorf("copied ledger fails verification at block %d", brokenAt)
	}
	return nil
}

// restrictTree applies owner-only access to a file or every file under a
// directory; a missing path is ignored.
func restrictTree(root string) error {
	if _, err := os.Stat(root); err != nil {
		return nil
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		return secfile.Restrict(p)
	})
}

// copyTree copies a file or directory, keeping permission bits.
func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		target := filepath.Join(to, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
}

func init() {
	dataMigrateCmd.Flags().String("to", "", "destination data directory (must not already hold ZDS Core state)")
	dataCmd.AddCommand(dataWhereCmd, dataMigrateCmd)
	rootCmd.AddCommand(dataCmd)
}
