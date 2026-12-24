package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/workflow"
	"github.com/spf13/cobra"
)

var workflowCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new workflow",
	Run: func(cmd *cobra.Command, args []string) {
		tenantSlug, _ := cmd.Flags().GetString("tenant")
		name, _ := cmd.Flags().GetString("name")
		trigger, _ := cmd.Flags().GetString("trigger")
		description, _ := cmd.Flags().GetString("description")

		if name == "" {
			fmt.Fprintln(os.Stderr, "error: --name is required")
			os.Exit(1)
		}
		if trigger == "" {
			fmt.Fprintln(os.Stderr, "error: --trigger is required")
			os.Exit(1)
		}

		if !workflow.ValidTrigger(trigger) {
			fmt.Fprintf(os.Stderr, "error: invalid trigger %q\n", trigger)
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		id, err := db.InsertWorkflow(tid, name, description, trigger, "{}", "[]")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating workflow: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Created workflow %d: %s (trigger: %s)\n", id, name, trigger)
	},
}

func init() {
	workflowCreateCmd.Flags().String("tenant", "default", "tenant slug")
	workflowCreateCmd.Flags().String("name", "", "workflow name (required)")
	workflowCreateCmd.Flags().String("trigger", "", "trigger type: finding_created, severity_match, cve_match, agent_offline, cert_expiring, manual, tier0_change (required)")
	workflowCreateCmd.Flags().String("description", "", "workflow description")
	workflowCmd.AddCommand(workflowCreateCmd)
}
