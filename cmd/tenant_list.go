package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var tenantListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all tenants",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tenants, err := db.ListTenants()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing tenants: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(tenants)
			return
		}

		if len(tenants) == 0 {
			fmt.Println("No tenants found.")
			return
		}

		fmt.Printf("%-4s %-20s %-15s %-20s %4s %4s %4s %4s\n",
			"ID", "NAME", "SLUG", "FRAMEWORKS", "CRIT", "HIGH", "MED", "LOW")
		fmt.Printf("%-4s %-20s %-15s %-20s %4s %4s %4s %4s\n",
			"--", "----", "----", "----------", "----", "----", "---", "---")

		for _, t := range tenants {
			name := t.Name
			if len(name) > 20 {
				name = name[:17] + "..."
			}
			frameworks := t.Frameworks
			if len(frameworks) > 20 {
				frameworks = frameworks[:17] + "..."
			}
			fmt.Printf("%-4d %-20s %-15s %-20s %4d %4d %4d %4d\n",
				t.ID, name, t.Slug, frameworks,
				t.CriticalSLADays, t.HighSLADays, t.MediumSLADays, t.LowSLADays)
		}

		fmt.Printf("\nTotal: %d tenants\n", len(tenants))
	},
}

func init() {
	tenantListCmd.Flags().Bool("json", false, "output as JSON")
	tenantCmd.AddCommand(tenantListCmd)
}
