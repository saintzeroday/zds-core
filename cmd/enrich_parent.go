package cmd

import "github.com/spf13/cobra"

var enrichCmd = &cobra.Command{
	Use:   "enrich",
	Short: "Finding enrichment commands (IOC matching, threat intel correlation)",
}

func init() {
	rootCmd.AddCommand(enrichCmd)
}
