package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Generate reports (summary, assets, findings, compliance)",
}

// resolveTenantID looks up a tenant by slug and returns its ID.
// Exits with an error message if the tenant is not found.
func resolveTenantID(db *store.DB, slug string) int64 {
	tenant, err := db.GetTenantBySlug(slug)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error looking up tenant: %v\n", err)
		os.Exit(1)
	}
	if tenant == nil {
		fmt.Fprintf(os.Stderr, "error: tenant %q not found\n", slug)
		os.Exit(1)
	}
	return tenant.ID
}

func init() {
	rootCmd.AddCommand(reportCmd)
}
