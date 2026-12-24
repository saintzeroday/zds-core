package cmd

import "github.com/spf13/cobra"

var cloudCmd = &cobra.Command{
	Use:   "cloud",
	Short: "Cloud security assessment commands",
}

func init() {
	rootCmd.AddCommand(cloudCmd)
}
