package cmd

import "github.com/spf13/cobra"

var diamondCmd = &cobra.Command{
	Use:   "diamond",
	Short: "Diamond Model analysis and activity threading",
}

func init() {
	rootCmd.AddCommand(diamondCmd)
}
