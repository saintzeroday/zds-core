package cmd

import (
	"fmt"

	"github.com/saintzeroday/zds-core/hunting"
	"github.com/spf13/cobra"
)

var huntingCmd = &cobra.Command{
	Use:   "hunting",
	Short: "Threat hunting — built-in hypotheses and query library",
}

var huntingHypothesesCmd = &cobra.Command{
	Use:   "hypotheses",
	Short: "List the built-in threat-hunting hypotheses",
	Run: func(cmd *cobra.Command, args []string) {
		queries := hunting.DefaultHypotheses()
		for _, q := range queries {
			fmt.Printf("• %s\n", q.Name)
			fmt.Printf("    source: %-8s  mitre: %v\n", q.DataSource, q.MitreIDs)
			if q.Description != "" {
				fmt.Printf("    %s\n", q.Description)
			}
		}
		fmt.Printf("\n%d built-in hypotheses\n", len(queries))
	},
}

func init() {
	huntingCmd.AddCommand(huntingHypothesesCmd)
	rootCmd.AddCommand(huntingCmd)
}
