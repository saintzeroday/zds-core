package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/workflow"
	"github.com/spf13/cobra"
)

var workflowRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Manually execute a workflow",
	Run: func(cmd *cobra.Command, args []string) {
		workflowID, _ := cmd.Flags().GetInt64("id")
		event, _ := cmd.Flags().GetString("event")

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

		if !wf.Enabled {
			fmt.Fprintf(os.Stderr, "error: workflow %d is disabled\n", workflowID)
			os.Exit(1)
		}

		// Parse steps from stored JSON.
		var steps []workflow.WorkflowStep
		if wf.StepsJSON != "" && wf.StepsJSON != "[]" {
			if err := json.Unmarshal([]byte(wf.StepsJSON), &steps); err != nil {
				fmt.Fprintf(os.Stderr, "error parsing workflow steps: %v\n", err)
				os.Exit(1)
			}
		}

		if event == "" {
			event = "manual"
		}

		wfObj := &workflow.Workflow{
			ID:       wf.ID,
			TenantID: wf.TenantID,
			Name:     wf.Name,
			Trigger:  wf.TriggerType,
			Enabled:  wf.Enabled,
			Steps:    steps,
		}

		engine := workflow.NewEngine(db)
		exec, err := engine.Execute(wfObj, event)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error executing workflow: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Execution %d: %s (%d steps)\n", exec.ID, exec.Status, len(exec.Steps))
		for _, step := range exec.Steps {
			fmt.Printf("  step %d: %s — %s\n", step.StepNumber, step.Name, step.Status)
			if step.Output != "" {
				fmt.Printf("    output: %s\n", step.Output)
			}
			if step.Error != "" {
				fmt.Printf("    error: %s\n", step.Error)
			}
		}
	},
}

func init() {
	workflowRunCmd.Flags().Int64("id", 0, "workflow ID (required)")
	workflowRunCmd.Flags().String("event", "", "trigger event description (default: manual)")
	workflowCmd.AddCommand(workflowRunCmd)
}
