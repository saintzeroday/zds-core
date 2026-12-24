package cmd

import "github.com/spf13/cobra"

var exportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export data (CycloneDX SBOM, CSAF advisory, OSCAL compliance)",
}

func init() {
	rootCmd.AddCommand(exportCmd)
}
