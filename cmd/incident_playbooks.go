package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/incident"
	"github.com/spf13/cobra"
)

var incidentPlaybooksCmd = &cobra.Command{
	Use:   "playbooks",
	Short: "List available incident response playbooks",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		playbooks := incident.DefaultPlaybooks()

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(playbooks)
			return
		}

		fmt.Println("Available Playbooks:")
		fmt.Println()
		for _, pb := range playbooks {
			fmt.Printf("  %s (%s)\n", pb.Name, pb.Category)
			for _, step := range pb.Steps {
				req := ""
				if step.Required {
					req = " *"
				}
				fmt.Printf("    %d. [%s] %s%s\n", step.StepNumber, step.Phase, step.Title, req)
			}
			fmt.Println()
		}
	},
}

func init() {
	incidentPlaybooksCmd.Flags().Bool("json", false, "output as JSON")
	incidentCmd.AddCommand(incidentPlaybooksCmd)
}
