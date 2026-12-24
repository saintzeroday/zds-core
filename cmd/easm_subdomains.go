package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var easmSubdomainsCmd = &cobra.Command{
	Use:   "subdomains",
	Short: "List subdomains",
	RunE:  runEASMSubdomains,
}

func init() {
	easmCmd.AddCommand(easmSubdomainsCmd)
	easmSubdomainsCmd.Flags().String("domain", "", "filter by parent domain")
	easmSubdomainsCmd.Flags().Bool("json", false, "output results as JSON")
	easmSubdomainsCmd.Flags().String("tenant", "default", "tenant slug")
}

func runEASMSubdomains(cmd *cobra.Command, _ []string) error {
	domain, _ := cmd.Flags().GetString("domain")
	asJSON, _ := cmd.Flags().GetBool("json")
	tenantSlug, _ := cmd.Flags().GetString("tenant")

	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()

	tenant, err := db.GetTenantBySlug(tenantSlug)
	if err != nil {
		return fmt.Errorf("tenant %q not found: %w", tenantSlug, err)
	}

	var subs []easm.SubdomainRecord
	if domain != "" {
		subs, err = db.ListSubdomainsByDomain(tenant.ID, domain)
	} else {
		subs, err = db.ListSubdomains(tenant.ID)
	}
	if err != nil {
		return fmt.Errorf("listing subdomains: %w", err)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(subs)
	}

	if len(subs) == 0 {
		fmt.Println("No subdomains found.")
		return nil
	}

	fmt.Printf("\n%-6s %-25s %-30s %-8s %-20s %-8s %s\n",
		"ID", "Domain", "Subdomain", "Type", "Value", "Active", "Source")
	fmt.Println("------ ------------------------- ------------------------------ -------- -------------------- -------- ----------")
	for _, s := range subs {
		active := "yes"
		if !s.IsActive {
			active = "no"
		}
		fmt.Printf("%-6d %-25s %-30s %-8s %-20s %-8s %s\n",
			s.ID, truncate(s.Domain, 25), truncate(s.Subdomain, 30),
			s.RecordType, truncate(s.Value, 20), active, s.Source)
	}
	fmt.Printf("\nTotal: %d subdomains\n", len(subs))

	return nil
}
