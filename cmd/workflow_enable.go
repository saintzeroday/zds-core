package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var workflowEnableCmd = &cobra.Command{
	Use:   "enable",
	Short: "Enable a workflow",
	Run: func(cmd *cobra.Command, args []string) {
		workflowID, _ := cmd.Flags().GetInt64("id")

		if workflowID == 0 {
			fmt.Fprintln(os.Stderr, "error: --id is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		wf, err := db.GetWorkflow(workflowID, 1)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting workflow: %v\n", err)
			os.Exit(1)
		}
		if wf == nil {
			fmt.Fprintf(os.Stderr, "error: workflow %d not found\n", workflowID)
			os.Exit(1)
		}

		if err := db.UpdateWorkflowEnabled(workflowID, 1, true); err != nil {
			fmt.Fprintf(os.Stderr, "error enabling workflow: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Enabled workflow %d: %s\n", workflowID, wf.Name)
	},
}

var workflowDisableCmd = &cobra.Command{
	Use:   "disable",
	Short: "Disable a workflow",
	Run: func(cmd *cobra.Command, args []string) {
		workflowID, _ := cmd.Flags().GetInt64("id")

		if workflowID == 0 {
			fmt.Fprintln(os.Stderr, "error: --id is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		wf, err := db.GetWorkflow(workflowID, 1)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting workflow: %v\n", err)
			os.Exit(1)
		}
		if wf == nil {
			fmt.Fprintf(os.Stderr, "error: workflow %d not found\n", workflowID)
			os.Exit(1)
		}

		if err := db.UpdateWorkflowEnabled(workflowID, 1, false); err != nil {
			fmt.Fprintf(os.Stderr, "error disabling workflow: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Disabled workflow %d: %s\n", workflowID, wf.Name)
	},
}

func init() {
	workflowEnableCmd.Flags().Int64("id", 0, "workflow ID (required)")
	workflowDisableCmd.Flags().Int64("id", 0, "workflow ID (required)")
	workflowCmd.AddCommand(workflowEnableCmd)
	workflowCmd.AddCommand(workflowDisableCmd)
}
