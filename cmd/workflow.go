package cmd

import "github.com/spf13/cobra"

var workflowCmd = &cobra.Command{
	Use:   "workflow",
	Short: "Workflow automation commands",
}

func init() {
	rootCmd.AddCommand(workflowCmd)
}
