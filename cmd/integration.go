package cmd

import "github.com/spf13/cobra"

var integrationCmd = &cobra.Command{
	Use:   "integration",
	Short: "External integrations (Jira, Slack)",
}

func init() {
	rootCmd.AddCommand(integrationCmd)
}
