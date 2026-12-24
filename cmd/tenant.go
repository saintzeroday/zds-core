package cmd

import "github.com/spf13/cobra"

var tenantCmd = &cobra.Command{
	Use:   "tenant",
	Short: "Multi-tenant management commands",
}

func init() {
	rootCmd.AddCommand(tenantCmd)
}
