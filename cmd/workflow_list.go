package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var workflowListCmd = &cobra.Command{
	Use:   "list",
	Short: "List workflows",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		workflows, err := db.ListWorkflows(tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing workflows: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(workflows)
			return
		}

		if len(workflows) == 0 {
			fmt.Println("No workflows found.")
			return
		}

		fmt.Printf("%-4s %-30s %-18s %-8s %-6s %-20s\n",
			"ID", "NAME", "TRIGGER", "ENABLED", "RUNS", "CREATED")
		fmt.Printf("%-4s %-30s %-18s %-8s %-6s %-20s\n",
			"--", "----", "-------", "-------", "----", "-------")
		for _, wf := range workflows {
			name := wf.Name
			if len(name) > 30 {
				name = name[:27] + "..."
			}
			enabled := "no"
			if wf.Enabled {
				enabled = "yes"
			}
			fmt.Printf("%-4d %-30s %-18s %-8s %-6d %-20s\n",
				wf.ID, name, wf.TriggerType, enabled, wf.RunCount,
				wf.CreatedAt.Format("2006-01-02 15:04"))
		}
	},
}

func init() {
	workflowListCmd.Flags().Bool("json", false, "output as JSON")
	workflowListCmd.Flags().String("tenant", "default", "tenant slug")
	workflowCmd.AddCommand(workflowListCmd)
}
