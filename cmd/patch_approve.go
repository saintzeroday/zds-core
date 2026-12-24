package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var patchApproveCmd = &cobra.Command{
	Use:   "approve",
	Short: "Approve a patch for deployment",
	Run: func(cmd *cobra.Command, args []string) {
		patchID, _ := cmd.Flags().GetInt64("id")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		if patchID == 0 {
			fmt.Fprintln(os.Stderr, "error: --id is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		// Verify patch exists and belongs to tenant.
		patch, err := db.GetPatchEntry(patchID, tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting patch: %v\n", err)
			os.Exit(1)
		}
		if patch == nil {
			fmt.Fprintf(os.Stderr, "error: patch %d not found\n", patchID)
			os.Exit(1)
		}

		if err := db.ApprovePatch(patchID, tid, "cli"); err != nil {
			fmt.Fprintf(os.Stderr, "error approving patch: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Approved patch %d (%s %s)\n", patchID, patch.PackageName, patch.AvailableVersion)
	},
}

func init() {
	patchApproveCmd.Flags().Int64("id", 0, "patch ID to approve (required)")
	patchApproveCmd.Flags().String("tenant", "default", "tenant slug")
	patchCmd.AddCommand(patchApproveCmd)
}
