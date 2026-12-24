package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var tenantShowCmd = &cobra.Command{
	Use:   "show <slug>",
	Short: "Show details for a single tenant",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		slug := args[0]
		asJSON, _ := cmd.Flags().GetBool("json")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tenant, err := db.GetTenantBySlug(slug)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error looking up tenant: %v\n", err)
			os.Exit(1)
		}
		if tenant == nil {
			fmt.Fprintf(os.Stderr, "error: tenant %q not found\n", slug)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(tenant)
			return
		}

		fmt.Printf("Tenant: %s\n", tenant.Name)
		fmt.Printf("  ID:         %d\n", tenant.ID)
		fmt.Printf("  Slug:       %s\n", tenant.Slug)
		fmt.Printf("  Frameworks: %s\n", tenant.Frameworks)
		fmt.Printf("  SLA Days:\n")
		fmt.Printf("    Critical: %d\n", tenant.CriticalSLADays)
		fmt.Printf("    High:     %d\n", tenant.HighSLADays)
		fmt.Printf("    Medium:   %d\n", tenant.MediumSLADays)
		fmt.Printf("    Low:      %d\n", tenant.LowSLADays)
		fmt.Printf("  Created:    %s\n", tenant.CreatedAt.Format("2006-01-02 15:04:05"))
		fmt.Printf("  Updated:    %s\n", tenant.UpdatedAt.Format("2006-01-02 15:04:05"))
	},
}

func init() {
	tenantShowCmd.Flags().Bool("json", false, "output as JSON")
	tenantCmd.AddCommand(tenantShowCmd)
}
