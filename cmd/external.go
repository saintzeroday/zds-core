package cmd

import "github.com/spf13/cobra"

var externalCmd = &cobra.Command{
	Use:   "external",
	Short: "External network scanning commands",
}

func init() {
	rootCmd.AddCommand(externalCmd)
}
