package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var patchStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show patch statistics",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		stats, err := db.GetPatchStats(tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting patch stats: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(stats)
			return
		}

		fmt.Println("PATCH STATUS")
		fmt.Println(strings.Repeat("=", 40))
		fmt.Printf("  Total patches:      %d\n", stats.TotalPatches)
		fmt.Printf("  Pending approval:   %d\n", stats.PendingApproval)
		fmt.Printf("  Approved:           %d\n", stats.Approved)
		fmt.Printf("  Deployed:           %d\n", stats.Deployed)
		fmt.Printf("  Installed:          %d\n", stats.Installed)
		fmt.Printf("  Failed:             %d\n", stats.Failed)
		fmt.Printf("  Critical pending:   %d\n", stats.CriticalPending)
		fmt.Printf("  Assets need patches:%d\n", stats.AssetsNeedPatches)
	},
}

func init() {
	patchStatusCmd.Flags().Bool("json", false, "output as JSON")
	patchStatusCmd.Flags().String("tenant", "default", "tenant slug")
	patchCmd.AddCommand(patchStatusCmd)
}
