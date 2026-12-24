package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/integrity"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var verifyCmd = &cobra.Command{
	Use:   "verify",
	Short: "Verify scan integrity using Merkle tree root",
	Run: func(cmd *cobra.Command, args []string) {
		scanID, _ := cmd.Flags().GetInt64("scan-id")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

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

		// Get the scan run.
		sr, err := db.GetScanRun(scanID, tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting scan run: %v\n", err)
			os.Exit(1)
		}
		if sr == nil {
			fmt.Fprintf(os.Stderr, "error: scan run %d not found\n", scanID)
			os.Exit(1)
		}

		// Get the stored merkle root.
		root, err := db.GetScanMerkleRoot(scanID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting merkle root: %v\n", err)
			os.Exit(1)
		}
		if root == "" {
			fmt.Fprintf(os.Stderr, "[!] Integrity not verified: no integrity hash stored for scan %d\n", scanID)
			os.Exit(1)
		}

		// Get all findings for this tenant.
		findings, err := db.ListFindingsByTenant(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing findings: %v\n", err)
			os.Exit(1)
		}

		result, err := integrity.VerifyScanRun(findings, root)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error verifying: %v\n", err)
			os.Exit(1)
		}

		result.ScanID = scanID

		if result.Match {
			fmt.Printf("[+] Integrity verified: scan %d — root matches (%d findings)\n", scanID, result.FindingCount)
			fmt.Printf("    Root: %s\n", result.ComputedRoot)
		} else {
			fmt.Printf("[!] INTEGRITY FAILURE: scan %d — root mismatch!\n", scanID)
			fmt.Printf("    Stored:   %s\n", result.StoredRoot)
			fmt.Printf("    Computed: %s\n", result.ComputedRoot)
			os.Exit(1)
		}
	},
}

func init() {
	verifyCmd.Flags().Int64("scan-id", 0, "scan run ID to verify")
	verifyCmd.Flags().String("tenant", "default", "tenant slug")
	rootCmd.AddCommand(verifyCmd)
}
