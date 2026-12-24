package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var scheduleEnableCmd = &cobra.Command{
	Use:   "enable",
	Short: "Enable a scheduled job",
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

		if err := db.EnableSchedule(existing.ID); err != nil {
			fmt.Fprintf(os.Stderr, "error enabling schedule: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("[+] Enabled schedule %q\n", name)
	},
}

var scheduleDisableCmd = &cobra.Command{
	Use:   "disable",
	Short: "Disable a scheduled job",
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

		if err := db.DisableSchedule(existing.ID); err != nil {
			fmt.Fprintf(os.Stderr, "error disabling schedule: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("[+] Disabled schedule %q\n", name)
	},
}

func init() {
	scheduleEnableCmd.Flags().String("name", "", "name of the scheduled job to enable")
	scheduleDisableCmd.Flags().String("name", "", "name of the scheduled job to disable")
	scheduleCmd.AddCommand(scheduleEnableCmd)
	scheduleCmd.AddCommand(scheduleDisableCmd)
}
