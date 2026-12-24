package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var patchPoliciesCmd = &cobra.Command{
	Use:   "policies",
	Short: "List patch policies",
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

		policies, err := db.ListPatchPolicies(tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing policies: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(policies)
			return
		}

		if len(policies) == 0 {
			fmt.Println("No patch policies found.")
			return
		}

		fmt.Printf("%-4s %-30s %-8s %-12s %-10s %-8s\n",
			"ID", "NAME", "OS", "CATEGORY", "SEVERITY", "ENABLED")
		fmt.Printf("%-4s %-30s %-8s %-12s %-10s %-8s\n",
			"--", "----", "--", "--------", "--------", "-------")
		for _, p := range policies {
			enabled := "yes"
			if !p.Enabled {
				enabled = "no"
			}
			name := p.Name
			if len(name) > 30 {
				name = name[:27] + "..."
			}
			fmt.Printf("%-4d %-30s %-8s %-12s %-10s %-8s\n",
				p.ID, name, p.OSFilter, p.CategoryFilter, p.SeverityFilter, enabled)
		}
	},
}

func init() {
	patchPoliciesCmd.Flags().Bool("json", false, "output as JSON")
	patchPoliciesCmd.Flags().String("tenant", "default", "tenant slug")
	patchCmd.AddCommand(patchPoliciesCmd)
}
