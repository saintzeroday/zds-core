package cmd

import (
	"fmt"

	"github.com/saintzeroday/zds-core/edr"

	// Register all EDR providers.
	_ "github.com/saintzeroday/zds-core/edr/crowdstrike"
	_ "github.com/saintzeroday/zds-core/edr/defender"
	_ "github.com/saintzeroday/zds-core/edr/sentinelone"
	_ "github.com/saintzeroday/zds-core/edr/wazuh"

	"github.com/spf13/cobra"
)

var edrCmd = &cobra.Command{
	Use:   "edr",
	Short: "EDR/XDR integration (Wazuh, CrowdStrike, SentinelOne, Defender)",
}

var edrProvidersCmd = &cobra.Command{
	Use:   "providers",
	Short: "List supported EDR providers",
	Run: func(_ *cobra.Command, _ []string) {
		fmt.Println("Supported EDR providers:")
		for _, name := range edr.ListProviders() {
			fmt.Printf("  - %s\n", name)
		}
	},
}

func init() {
	rootCmd.AddCommand(edrCmd)
	edrCmd.AddCommand(edrProvidersCmd)
}
