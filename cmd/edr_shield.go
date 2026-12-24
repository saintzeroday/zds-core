package cmd

import "github.com/spf13/cobra"

var edrShieldCmd = &cobra.Command{
	Use:   "shield",
	Short: "EDR tampering detection (EDR Shield)",
}

func init() {
	edrCmd.AddCommand(edrShieldCmd)
}
