// Package cmd implements the Cobra CLI command tree for ZDS Core.
//
// Every subcommand (discover, scan, enrich, serve, export, etc.) lives in its
// own file and registers itself via init(). The root command establishes the
// global --db flag that all subcommands use to open the SQLite database.
//
// Architecture:
//   - Commands are organized by domain: internal/external scanning, vuln sync,
//     EDR, patches, incidents, workflows, EASM, ITDR, threat intel, etc.
//   - Long-running operations (scans, syncs) run in goroutines and report
//     progress through the JobTracker (see api/jobs.go).
//   - The "serve" command starts the REST API + optional web dashboard.
package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/saintzeroday/zds-core/scanner"
	"github.com/spf13/cobra"
)

// dbPath is the global database path, set by the --db persistent flag.
// Every subcommand that needs persistence opens this path via store.Open().
var dbPath string

var rootCmd = &cobra.Command{
	Use:   "zds-core",
	Short: "ZDS Core — cybersecurity scanning engine",
	Long:  "Zero Day Security scanning engine. Windows-first, CLI-driven, reliability over flash.",
	// PersistentPreRunE resolves the data location (see datadir.go) and ties
	// all on-disk artifacts (scan tool outputs) to the same directory as the
	// database, so a service installed in a read-only location (e.g. Program
	// Files) still writes to a writable place.
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if err := applyDataPaths(); err != nil {
			return err
		}
		scanner.ArtifactsDir = filepath.Join(filepath.Dir(dbPath), "runs")
		return nil
	},
}

// SetVersion sets the version string shown by `zds-core version`.
func SetVersion(v string) {
	rootCmd.Version = v
}

// Execute runs the root command, printing any error to stderr and exiting non-zero.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&dbPath, "db", "", "path to SQLite database (default: ZDS_DB, ZDS_DATA_DIR, a legacy ./zds-core.db, else the platform data dir; see 'zds-core data where')")
	rootCmd.PersistentFlags().StringVar(&dataDirFlag, "data-dir", "", "directory for the database and all ZDS Core state (env ZDS_DATA_DIR)")
}
