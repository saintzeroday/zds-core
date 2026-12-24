package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/workflow"
	"github.com/spf13/cobra"
)

var workflowTemplatesCmd = &cobra.Command{
	Use:   "templates",
	Short: "List built-in workflow templates",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		templates := workflow.DefaultTemplates()

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(templates)
			return
		}

		fmt.Println("Available Workflow Templates:")
		fmt.Println()
		for _, t := range templates {
			enabled := "yes"
			if !t.Enabled {
				enabled = "no"
			}
			fmt.Printf("  %s (trigger: %s, enabled: %s)\n", t.Name, t.Trigger, enabled)
			if t.Description != "" {
				fmt.Printf("    %s\n", t.Description)
			}
			for _, step := range t.Steps {
				approval := ""
				if step.RequireApproval {
					approval = " [approval required]"
				}
				fmt.Printf("    %d. %s (%s)%s\n", step.StepNumber, step.Name, step.Action, approval)
			}
			fmt.Println()
		}
	},
}

func init() {
	workflowTemplatesCmd.Flags().Bool("json", false, "output as JSON")
	workflowCmd.AddCommand(workflowTemplatesCmd)
}
