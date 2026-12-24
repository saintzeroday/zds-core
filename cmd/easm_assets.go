package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var easmAssetsCmd = &cobra.Command{
	Use:   "assets",
	Short: "List external assets",
	RunE:  runEASMAssets,
}

func init() {
	easmCmd.AddCommand(easmAssetsCmd)
	easmAssetsCmd.Flags().String("type", "", "filter by asset type (subdomain, ip_address, certificate, etc.)")
	easmAssetsCmd.Flags().String("risk", "", "filter by risk level (critical, high, medium, low, info)")
	easmAssetsCmd.Flags().Bool("json", false, "output results as JSON")
	easmAssetsCmd.Flags().String("tenant", "default", "tenant slug")
}

func runEASMAssets(cmd *cobra.Command, _ []string) error {
	assetType, _ := cmd.Flags().GetString("type")
	riskLevel, _ := cmd.Flags().GetString("risk")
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

	var assets []easm.ExternalAsset
	switch {
	case assetType != "":
		assets, err = db.ListExternalAssetsByType(tenant.ID, assetType)
	case riskLevel != "":
		assets, err = db.ListExternalAssetsByRisk(tenant.ID, riskLevel)
	default:
		assets, err = db.ListExternalAssets(tenant.ID)
	}
	if err != nil {
		return fmt.Errorf("listing assets: %w", err)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(assets)
	}

	if len(assets) == 0 {
		fmt.Println("No external assets found.")
		return nil
	}

	fmt.Printf("\n%-6s %-16s %-30s %-12s %-8s %-6s %s\n",
		"ID", "Type", "Value", "Risk", "Score", "Port", "Hostname")
	fmt.Println("------ ---------------- ------------------------------ ------------ -------- ------ --------------------")
	for _, a := range assets {
		fmt.Printf("%-6d %-16s %-30s %-12s %-8d %-6d %s\n",
			a.ID, truncate(a.Type, 16), truncate(a.Value, 30),
			a.RiskLevel, a.RiskScore, a.Port, truncate(a.Hostname, 20))
	}
	fmt.Printf("\nTotal: %d assets\n", len(assets))

	return nil
}
