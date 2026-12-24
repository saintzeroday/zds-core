package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/ueba"
	"github.com/spf13/cobra"
)

var uebaCmd = &cobra.Command{
	Use:   "ueba",
	Short: "User/entity behavior analytics — baseline and anomaly detection",
}

var uebaAnalyzeCmd = &cobra.Command{
	Use:   "analyze",
	Short: "Build a behavior baseline from observations and flag anomalies in the last one",
	Long: "Reads a JSON array of observations (entity_type, entity_id, timestamp,\n" +
		"source_ip, geo_location, resource, event_count). All but the final\n" +
		"observation train the baseline; the final one is scored for anomalies.",
	RunE: func(cmd *cobra.Command, args []string) error {
		file, _ := cmd.Flags().GetString("file")
		data, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("reading %s: %w", file, err)
		}
		var obs []ueba.Observation
		if err := json.Unmarshal(data, &obs); err != nil {
			return fmt.Errorf("parsing observations: %w", err)
		}
		if len(obs) < 2 {
			return fmt.Errorf("need at least 2 observations (train + test), got %d", len(obs))
		}

		baseline := ueba.Baseline{EntityType: obs[0].EntityType, EntityID: obs[0].EntityID}
		for _, o := range obs[:len(obs)-1] {
			ueba.UpdateBaseline(&baseline, o)
		}
		test := obs[len(obs)-1]
		anomalies := ueba.DetectAnomalies(baseline, test)

		fmt.Printf("entity %s/%s — trained on %d observations\n", baseline.EntityType, baseline.EntityID, len(obs)-1)
		if len(anomalies) == 0 {
			fmt.Println("no anomalies in the latest observation")
			return nil
		}
		risk := ueba.CalculateEntityRisk(anomalies)
		fmt.Printf("%d anomaly(ies), entity risk score %.1f:\n", len(anomalies), risk.RiskScore)
		for _, a := range anomalies {
			fmt.Printf("  [%s] %s — %s\n", a.Severity, a.AnomalyType, a.Description)
		}
		return nil
	},
}

func init() {
	uebaAnalyzeCmd.Flags().String("file", "", "path to a JSON array of observations (required)")
	_ = uebaAnalyzeCmd.MarkFlagRequired("file")
	uebaCmd.AddCommand(uebaAnalyzeCmd)
	rootCmd.AddCommand(uebaCmd)
}
