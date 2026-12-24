package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var scheduleDeleteCmd = &cobra.Command{
	Use:   "delete",
	Short: "Delete a scheduled job",
	Run: func(cmd *cobra.Command, args []string) {
		name, _ := cmd.Flags().GetString("name")
		if name == "" {
			fmt.Fprintln(os.Stderr, "error: --name is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		existing, err := db.GetScheduleByName(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error looking up schedule: %v\n", err)
			os.Exit(1)
		}
		if existing == nil {
			fmt.Fprintf(os.Stderr, "error: schedule %q not found\n", name)
			os.Exit(1)
		}

		if err := db.DeleteSchedule(existing.ID, existing.TenantID); err != nil {
			fmt.Fprintf(os.Stderr, "error deleting schedule: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("[+] Deleted schedule %q (id=%d)\n", name, existing.ID)
	},
}

func init() {
	scheduleDeleteCmd.Flags().String("name", "", "name of the scheduled job to delete")
	scheduleCmd.AddCommand(scheduleDeleteCmd)
}
