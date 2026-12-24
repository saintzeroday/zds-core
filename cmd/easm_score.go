package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var easmScoreCmd = &cobra.Command{
	Use:   "score",
	Short: "Score or rescore an external asset",
	RunE:  runEASMScore,
}

func init() {
	easmCmd.AddCommand(easmScoreCmd)
	easmScoreCmd.Flags().Int64("id", 0, "asset ID to score")
	easmScoreCmd.Flags().Bool("json", false, "output results as JSON")
	_ = easmScoreCmd.MarkFlagRequired("id")
}

func runEASMScore(cmd *cobra.Command, _ []string) error {
	assetID, _ := cmd.Flags().GetInt64("id")
	asJSON, _ := cmd.Flags().GetBool("json")

	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()

	asset, err := db.GetExternalAsset(assetID, 1)
	if err != nil {
		return fmt.Errorf("fetching asset: %w", err)
	}
	if asset == nil {
		return fmt.Errorf("asset %d not found", assetID)
	}

	engine := easm.NewEngine()
	score := engine.ScoreAsset(asset)

	// Persist the updated risk
	if err := db.UpdateExternalAssetRisk(asset.ID, 1, asset.RiskScore, asset.RiskLevel, asset.RiskFactors); err != nil {
		return fmt.Errorf("updating risk: %w", err)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(asset)
	}

	fmt.Printf("\n=== EASM Risk Score: Asset %d ===\n", assetID)
	fmt.Printf("Type:       %s\n", asset.Type)
	fmt.Printf("Value:      %s\n", asset.Value)
	fmt.Printf("Risk Level: %s\n", asset.RiskLevel)
	fmt.Printf("Risk Score: %d\n", score)
	fmt.Println()

	if len(asset.RiskFactors) > 0 {
		fmt.Println("Risk Factors:")
		for _, f := range asset.RiskFactors {
			fmt.Printf("  - %s\n", f)
		}
	} else {
		fmt.Println("No risk factors detected.")
	}

	return nil
}
