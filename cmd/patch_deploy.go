package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var patchDeployCmd = &cobra.Command{
	Use:   "deploy",
	Short: "Create a deployment record for a patch",
	Run: func(cmd *cobra.Command, args []string) {
		patchID, _ := cmd.Flags().GetInt64("id")
		assetID, _ := cmd.Flags().GetInt64("asset-id")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		if patchID == 0 {
			fmt.Fprintln(os.Stderr, "error: --id is required")
			os.Exit(1)
		}
		if assetID == 0 {
			fmt.Fprintln(os.Stderr, "error: --asset-id is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		// Verify patch exists.
		patch, err := db.GetPatchEntry(patchID, tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting patch: %v\n", err)
			os.Exit(1)
		}
		if patch == nil {
			fmt.Fprintf(os.Stderr, "error: patch %d not found\n", patchID)
			os.Exit(1)
		}

		d := &model.PatchDeployment{
			TenantID:     tid,
			PatchID:      patchID,
			AssetID:      assetID,
			Status:       "pending",
			RebootNeeded: patch.RebootRequired,
		}

		deployID, err := db.InsertPatchDeployment(d)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating deployment: %v\n", err)
			os.Exit(1)
		}

		// Mark patch as deployed.
		if err := db.UpdatePatchStatus(patchID, "deployed"); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not update patch status: %v\n", err)
		}

		fmt.Printf("Created deployment %d: patch %d → asset %d (status: pending)\n", deployID, patchID, assetID)
	},
}

func init() {
	patchDeployCmd.Flags().Int64("id", 0, "patch ID to deploy (required)")
	patchDeployCmd.Flags().Int64("asset-id", 0, "target asset ID (required)")
	patchDeployCmd.Flags().String("tenant", "default", "tenant slug")
	patchCmd.AddCommand(patchDeployCmd)
}
