package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var easmStatsCmd = &cobra.Command{
	Use:   "stats",
	Short: "Attack surface statistics dashboard",
	RunE:  runEASMStats,
}

func init() {
	easmCmd.AddCommand(easmStatsCmd)
	easmStatsCmd.Flags().Bool("json", false, "output results as JSON")
	easmStatsCmd.Flags().String("tenant", "default", "tenant slug")
}

func runEASMStats(cmd *cobra.Command, _ []string) error {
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

	stats, err := db.ExternalAssetStats(tenant.ID)
	if err != nil {
		return fmt.Errorf("fetching stats: %w", err)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(stats)
	}

	fmt.Println()
	fmt.Println("=== External Attack Surface Statistics ===")
	fmt.Println()
	fmt.Printf("  Total Assets:      %d\n", stats.TotalAssets)
	fmt.Printf("  New Assets:        %d\n", stats.NewAssets)
	fmt.Println()
	fmt.Println("  Risk Breakdown:")
	fmt.Printf("    Critical:  %d\n", stats.CriticalRisk)
	fmt.Printf("    High:      %d\n", stats.HighRisk)
	fmt.Printf("    Medium:    %d\n", stats.MediumRisk)
	fmt.Printf("    Low:       %d\n", stats.LowRisk)
	fmt.Printf("    Info:      %d\n", stats.InfoRisk)
	fmt.Println()
	fmt.Printf("  Certificates:      %d total, %d expired, %d expiring soon\n",
		stats.TotalCerts, stats.ExpiredCerts, stats.ExpiringSoon)
	fmt.Printf("  Subdomains:        %d\n", stats.TotalSubdomains)

	return nil
}
