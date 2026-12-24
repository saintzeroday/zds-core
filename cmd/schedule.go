package cmd

import "github.com/spf13/cobra"

var scheduleCmd = &cobra.Command{
	Use:   "schedule",
	Short: "Scheduling and automation commands",
}

func init() {
	rootCmd.AddCommand(scheduleCmd)
}
