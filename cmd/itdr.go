package cmd

import "github.com/spf13/cobra"

var itdrCmd = &cobra.Command{
	Use:   "itdr",
	Short: "Identity Threat Detection and Response",
}

func init() {
	rootCmd.AddCommand(itdrCmd)
}
