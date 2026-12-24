package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/robfig/cron/v3"
	"github.com/spf13/cobra"
)

var scheduleRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Run the schedule daemon (foreground)",
	Long:  "Starts the scheduler daemon that executes jobs according to their cron expressions. Runs in the foreground — use systemd to manage as a service.",
	Run: func(cmd *cobra.Command, args []string) {
		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		schedules, err := db.ListEnabledSchedules()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error loading schedules: %v\n", err)
			os.Exit(1)
		}

		if len(schedules) == 0 {
			fmt.Println("[!] No enabled schedules found")
			os.Exit(0)
		}

		c := cron.New(cron.WithParser(cron.NewParser(
			cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow,
		)))

		for _, s := range schedules {
			schedule := s // capture loop var
			_, err := c.AddFunc(schedule.CronExpr, func() {
				executeSchedule(db, schedule)
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] Invalid cron for %q: %v\n", schedule.Name, err)
				continue
			}
			fmt.Printf("[+] Registered: %s (cron=%q, command=%q)\n", schedule.Name, schedule.CronExpr, schedule.Command)
		}

		c.Start()
		fmt.Printf("\n[*] Scheduler daemon running with %d job(s). Press Ctrl+C to stop.\n", len(schedules))

		// Wait for signal
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh

		fmt.Println("\n[*] Shutting down scheduler...")
		ctx := c.Stop()
		<-ctx.Done()
		fmt.Println("[+] Scheduler stopped")
	},
}

func executeSchedule(db *store.DB, s model.Schedule) {
	now := time.Now()
	fmt.Printf("[*] %s Executing: %s\n", now.Format("15:04:05"), s.Name)

	run := &model.ScheduleRun{
		ScheduleID: s.ID,
		StartedAt:  now,
		Status:     "running",
	}
	runID, err := db.InsertScheduleRun(run)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Error recording run for %s: %v\n", s.Name, err)
		return
	}

	// Execute as subprocess: zds-core <command> --db <dbPath>
	// The command field contains the subcommand and its flags
	cmdParts := strings.Fields(s.Command)
	if len(cmdParts) == 0 {
		db.CompleteScheduleRun(runID, "failed", "", "empty command")
		db.UpdateScheduleLastRun(s.ID, now, "failed")
		return
	}

	// Validate command parts to prevent injection via stored schedule commands.
	// Only allow alphanumeric, hyphens, dots, colons, slashes, and equals (for flags).
	for _, part := range cmdParts {
		if strings.ContainsAny(part, ";|&$`\\\"'(){}[]<>!\n\r") {
			db.CompleteScheduleRun(runID, "failed", "", "command contains disallowed characters")
			db.UpdateScheduleLastRun(s.ID, now, "failed")
			return
		}
	}

	// Find the current binary path
	binary, err := os.Executable()
	if err != nil {
		binary = "zds-core"
	}

	execArgs := append(cmdParts, "--db", dbPath)
	execCmd := exec.Command(binary, execArgs...)

	output, err := execCmd.CombinedOutput()

	status := "completed"
	errMsg := ""
	if err != nil {
		status = "failed"
		errMsg = err.Error()
		fmt.Fprintf(os.Stderr, "[!] %s failed: %v\n", s.Name, err)
	} else {
		fmt.Printf("[+] %s completed\n", s.Name)
	}

	db.CompleteScheduleRun(runID, status, string(output), errMsg)
	db.UpdateScheduleLastRun(s.ID, now, status)
}

func init() {
	scheduleCmd.AddCommand(scheduleRunCmd)
}
