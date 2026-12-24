package cmd

import "github.com/spf13/cobra"

var internalEnrichCmd = &cobra.Command{
	Use:   "enrich",
	Short: "Run Windows host enrichment via WinRM (credentialed)",
	RunE:  runEnrich("internal"),
}

func init() {
	internalEnrichCmd.Flags().String("target", "", "target IP address (e.g. 10.0.0.15)")
	internalEnrichCmd.Flags().String("user", "", `Windows user (e.g. CORP\admin)`)
	internalEnrichCmd.Flags().String("password", "", "Windows password (prefer --password-env)")
	internalEnrichCmd.Flags().String("password-env", "", "environment variable containing the Windows password")
	internalEnrichCmd.Flags().Bool("insecure", false, "use HTTP/5985 instead of HTTPS/5986 (not recommended)")
	internalCmd.AddCommand(internalEnrichCmd)
}
