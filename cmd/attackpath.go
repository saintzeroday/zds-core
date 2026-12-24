package cmd

import "github.com/spf13/cobra"

var attackpathCmd = &cobra.Command{
	Use:   "attackpath",
	Short: "Attack path analysis and tier-0 posture scoring",
}

func init() {
	rootCmd.AddCommand(attackpathCmd)
}
