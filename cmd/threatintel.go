package cmd

import "github.com/spf13/cobra"

var threatintelCmd = &cobra.Command{
	Use:   "threatintel",
	Short: "Threat intelligence (feeds, IOCs, matching, enrichment)",
}

func init() {
	rootCmd.AddCommand(threatintelCmd)
}
