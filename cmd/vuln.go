package cmd

import "github.com/spf13/cobra"

var vulnCmd = &cobra.Command{
	Use:   "vuln",
	Short: "Vulnerability data pipeline commands",
}

func init() {
	rootCmd.AddCommand(vulnCmd)
}
