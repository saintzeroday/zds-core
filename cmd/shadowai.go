package cmd

import "github.com/spf13/cobra"

var shadowaiCmd = &cobra.Command{
	Use:   "shadowai",
	Short: "Shadow AI detection and governance",
}

func init() {
	rootCmd.AddCommand(shadowaiCmd)
}
