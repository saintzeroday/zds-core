package cmd

import "github.com/spf13/cobra"

var eolCmd = &cobra.Command{
	Use:   "eol",
	Short: "End-of-life tracking and BOD 26-02 compliance",
}

func init() {
	rootCmd.AddCommand(eolCmd)
}
