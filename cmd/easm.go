package cmd

import "github.com/spf13/cobra"

var easmCmd = &cobra.Command{
	Use:   "easm",
	Short: "External Attack Surface Management",
}

func init() {
	rootCmd.AddCommand(easmCmd)
}
