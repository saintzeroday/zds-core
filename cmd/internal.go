package cmd

import "github.com/spf13/cobra"

var internalCmd = &cobra.Command{
	Use:   "internal",
	Short: "Internal network scanning commands",
}

func init() {
	rootCmd.AddCommand(internalCmd)
}
