package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var diamondCreateThreadCmd = &cobra.Command{
	Use:   "create-thread",
	Short: "Create an activity thread",
	Run: func(cmd *cobra.Command, args []string) {
		name, _ := cmd.Flags().GetString("name")
		adversary, _ := cmd.Flags().GetString("adversary")
		campaign, _ := cmd.Flags().GetString("campaign")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		if name == "" || adversary == "" {
			fmt.Fprintln(os.Stderr, "error: --name and --adversary are required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		id, err := db.InsertActivityThread(tid, name, adversary, campaign)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating thread: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Activity thread created: id=%d\n", id)
	},
}

func init() {
	diamondCreateThreadCmd.Flags().String("name", "", "thread name (required)")
	diamondCreateThreadCmd.Flags().String("adversary", "", "adversary name (required)")
	diamondCreateThreadCmd.Flags().String("campaign", "", "campaign name")
	diamondCreateThreadCmd.Flags().String("tenant", "default", "tenant slug")
	diamondCmd.AddCommand(diamondCreateThreadCmd)
}
