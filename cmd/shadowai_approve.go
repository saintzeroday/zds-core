package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/shadowai"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var shadowaiApproveCmd = &cobra.Command{
	Use:   "approve",
	Short: "Approve a Shadow AI discovery",
	Run: func(cmd *cobra.Command, args []string) {
		id, _ := cmd.Flags().GetInt64("id")
		by, _ := cmd.Flags().GetString("by")

		if id == 0 {
			fmt.Fprintln(os.Stderr, "error: --id is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		disc, err := db.GetShadowAIDiscovery(id, 1)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		if disc == nil {
			fmt.Fprintf(os.Stderr, "error: discovery %d not found\n", id)
			os.Exit(1)
		}

		if err := db.UpdateShadowAIDiscoveryStatus(id, 1, shadowai.StatusApproved, by); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Approved: %s on %s (ID %d)\n", disc.ToolName, disc.Hostname, id)
	},
}

func init() {
	shadowaiApproveCmd.Flags().Int64("id", 0, "discovery ID to approve")
	shadowaiApproveCmd.Flags().String("by", "", "who approved this")
	shadowaiCmd.AddCommand(shadowaiApproveCmd)
}
