package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/robfig/cron/v3"
	"github.com/spf13/cobra"
)

var scheduleCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new scheduled job",
	Run: func(cmd *cobra.Command, args []string) {
		name, _ := cmd.Flags().GetString("name")
		command, _ := cmd.Flags().GetString("command")
		cronExpr, _ := cmd.Flags().GetString("cron")

		if name == "" || command == "" || cronExpr == "" {
			fmt.Fprintln(os.Stderr, "error: --name, --command, and --cron are required")
			os.Exit(1)
		}

		// Validate cron expression
		parser := cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)
		if _, err := parser.Parse(cronExpr); err != nil {
			fmt.Fprintf(os.Stderr, "error: invalid cron expression %q: %v\n", cronExpr, err)
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		// Check if name already exists
		existing, err := db.GetScheduleByName(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error checking schedule: %v\n", err)
			os.Exit(1)
		}
		if existing != nil {
			fmt.Fprintf(os.Stderr, "error: schedule %q already exists (id=%d)\n", name, existing.ID)
			os.Exit(1)
		}

		s := &model.Schedule{
			TenantID: 1,
			Name:     name,
			Command:  command,
			CronExpr: cronExpr,
			Enabled:  true,
		}
		id, err := db.InsertSchedule(s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating schedule: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("[+] Created schedule %q (id=%d, cron=%q)\n", name, id, cronExpr)
		fmt.Printf("[+] Command: %s\n", command)
	},
}

func init() {
	scheduleCreateCmd.Flags().String("name", "", "unique name for the scheduled job")
	scheduleCreateCmd.Flags().String("command", "", "zds-core command to execute (e.g. \"internal discover --target 10.0.0.0/24\")")
	scheduleCreateCmd.Flags().String("cron", "", "cron expression (e.g. \"0 2 * * *\")")
	scheduleCmd.AddCommand(scheduleCreateCmd)
}
