package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var scheduleListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all scheduled jobs",
	Run: func(cmd *cobra.Command, args []string) {
		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		schedules, err := db.ListSchedules()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing schedules: %v\n", err)
			os.Exit(1)
		}

		if len(schedules) == 0 {
			fmt.Println("[+] No scheduled jobs found")
			return
		}

		fmt.Printf("%-4s %-20s %-15s %-8s %-20s %-12s %s\n",
			"ID", "NAME", "CRON", "ENABLED", "LAST RUN", "STATUS", "COMMAND")
		fmt.Println("---- -------------------- --------------- -------- -------------------- ------------ ----------------------------------------")

		for _, s := range schedules {
			enabled := "yes"
			if !s.Enabled {
				enabled = "no"
			}
			lastRun := "-"
			if !s.LastRunAt.IsZero() {
				lastRun = s.LastRunAt.Format("2006-01-02 15:04:05")
			}
			lastStatus := s.LastStatus
			if lastStatus == "" {
				lastStatus = "-"
			}
			fmt.Printf("%-4d %-20s %-15s %-8s %-20s %-12s %s\n",
				s.ID, s.Name, s.CronExpr, enabled, lastRun, lastStatus, s.Command)
		}

		fmt.Printf("\n[+] %d scheduled job(s)\n", len(schedules))
	},
}

func init() {
	scheduleCmd.AddCommand(scheduleListCmd)
}
