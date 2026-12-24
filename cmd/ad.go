package cmd

import "github.com/spf13/cobra"

var adCmd = &cobra.Command{
	Use:   "ad",
	Short: "Active Directory security assessment commands",
}

func init() {
	rootCmd.AddCommand(adCmd)
}
