package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var attackpathListCmd = &cobra.Command{
	Use:   "list",
	Short: "List previous attack path analysis results",
	RunE:  runAttackpathList,
}

func init() {
	attackpathCmd.AddCommand(attackpathListCmd)
	attackpathListCmd.Flags().String("tenant", "default", "tenant slug")
}

func runAttackpathList(cmd *cobra.Command, _ []string) error {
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

	results, err := db.ListAnalysisResults(tenant.ID)
	if err != nil {
		return fmt.Errorf("listing results: %w", err)
	}

	if len(results) == 0 {
		fmt.Fprintln(os.Stderr, "no attack path results found")
		return nil
	}

	fmt.Printf("%-5s  %-20s  %-10s  %-10s  %-12s  %s\n",
		"ID", "ANALYZED AT", "PATHS", "CRITICAL", "ASSETS RISK", "DURATION")
	fmt.Println("-----  --------------------  ----------  ----------  ------------  --------")

	for _, r := range results {
		fmt.Printf("%-5d  %-20s  %-10d  %-10d  %-12d  %dms\n",
			r.ID,
			r.AnalyzedAt.Format("2006-01-02 15:04:05"),
			r.TotalPaths,
			r.CriticalPaths,
			r.AssetsAtRisk,
			r.DurationMS,
		)
	}

	fmt.Printf("\n%d result(s)\n", len(results))
	return nil
}
