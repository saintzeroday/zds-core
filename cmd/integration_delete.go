package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var integrationDeleteCmd = &cobra.Command{
	Use:   "delete",
	Short: "Delete an integration",
	Run: func(cmd *cobra.Command, args []string) {
		id, _ := cmd.Flags().GetInt64("id")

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

		row, err := db.GetIntegration(id, 1)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting integration: %v\n", err)
			os.Exit(1)
		}
		if row == nil {
			fmt.Fprintf(os.Stderr, "error: integration %d not found\n", id)
			os.Exit(1)
		}

		if err := db.DeleteIntegration(id, 1); err != nil {
			fmt.Fprintf(os.Stderr, "error deleting integration: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Deleted integration %q (id=%d)\n", row.Name, id)
	},
}

func init() {
	integrationDeleteCmd.Flags().Int64("id", 0, "integration ID (required)")
	integrationCmd.AddCommand(integrationDeleteCmd)
}
