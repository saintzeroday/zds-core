package cmd

import "github.com/spf13/cobra"

var patchCmd = &cobra.Command{
	Use:   "patch",
	Short: "Patch management commands",
}

func init() {
	rootCmd.AddCommand(patchCmd)
}
