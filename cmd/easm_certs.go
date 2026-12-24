package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var easmCertsCmd = &cobra.Command{
	Use:   "certs",
	Short: "List certificates, optionally filter to expiring",
	RunE:  runEASMCerts,
}

func init() {
	easmCmd.AddCommand(easmCertsCmd)
	easmCertsCmd.Flags().Int("expiring-days", 0, "show only certificates expiring within N days")
	easmCertsCmd.Flags().Bool("json", false, "output results as JSON")
	easmCertsCmd.Flags().String("tenant", "default", "tenant slug")
}

func runEASMCerts(cmd *cobra.Command, _ []string) error {
	expiringDays, _ := cmd.Flags().GetInt("expiring-days")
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

	var certs []easm.Certificate
	if expiringDays > 0 {
		certs, err = db.ExpiringCertificates(tenant.ID, expiringDays)
	} else {
		certs, err = db.ListCertificates(tenant.ID)
	}
	if err != nil {
		return fmt.Errorf("listing certificates: %w", err)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(certs)
	}

	if len(certs) == 0 {
		fmt.Println("No certificates found.")
		return nil
	}

	fmt.Printf("\n%-6s %-30s %-25s %-12s %-12s %s\n",
		"ID", "Subject", "Issuer", "Not After", "Status", "Source")
	fmt.Println("------ ------------------------------ ------------------------- ------------ ------------ ----------")
	for _, c := range certs {
		status := "valid"
		if c.IsExpired {
			status = "expired"
		} else if c.IsExpiringSoon {
			status = "expiring"
		}
		if c.IsWeakAlgorithm {
			status += " (weak)"
		}
		fmt.Printf("%-6d %-30s %-25s %-12s %-12s %s\n",
			c.ID, truncate(c.Subject, 30), truncate(c.Issuer, 25),
			c.NotAfter.Format("2006-01-02"), status, c.Source)
	}
	fmt.Printf("\nTotal: %d certificates\n", len(certs))

	return nil
}
