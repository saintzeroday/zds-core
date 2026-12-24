package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var workflowExecutionsCmd = &cobra.Command{
	Use:   "executions",
	Short: "List workflow execution history",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")
		filterWorkflowID, _ := cmd.Flags().GetInt64("workflow-id")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		executions, err := db.ListExecutions(tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing executions: %v\n", err)
			os.Exit(1)
		}

		// Filter by workflow ID if specified.
		if filterWorkflowID > 0 {
			var filtered []store.ExecutionRow
			for _, e := range executions {
				if e.WorkflowID == filterWorkflowID {
					filtered = append(filtered, e)
				}
			}
			executions = filtered
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(executions)
			return
		}

		if len(executions) == 0 {
			fmt.Println("No executions found.")
			return
		}

		fmt.Printf("%-4s %-8s %-12s %-18s %-20s %-20s\n",
			"ID", "WF-ID", "STATUS", "TRIGGER", "STARTED", "COMPLETED")
		fmt.Printf("%-4s %-8s %-12s %-18s %-20s %-20s\n",
			"--", "-----", "------", "-------", "-------", "---------")
		for _, e := range executions {
			trigger := e.TriggerEvent
			if len(trigger) > 18 {
				trigger = trigger[:15] + "..."
			}
			completed := "-"
			if e.CompletedAt != nil {
				completed = e.CompletedAt.Format("2006-01-02 15:04")
			}
			fmt.Printf("%-4d %-8d %-12s %-18s %-20s %-20s\n",
				e.ID, e.WorkflowID, e.Status, trigger,
				e.StartedAt.Format("2006-01-02 15:04"), completed)
		}
	},
}

func init() {
	workflowExecutionsCmd.Flags().Bool("json", false, "output as JSON")
	workflowExecutionsCmd.Flags().String("tenant", "default", "tenant slug")
	workflowExecutionsCmd.Flags().Int64("workflow-id", 0, "filter by workflow ID")
	workflowCmd.AddCommand(workflowExecutionsCmd)
}
