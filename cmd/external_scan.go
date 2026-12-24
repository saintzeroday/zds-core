package cmd

import "github.com/spf13/cobra"

var externalScanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Run port/service scan (nmap -sV) on external network",
	Run:   runScan("external"),
}

func init() {
	externalScanCmd.Flags().String("target", "", "target subnet or host (e.g. 10.0.0.0/24)")
	externalScanCmd.Flags().String("ports", "", "specific ports to scan (e.g. 22,80,443)")
	externalScanCmd.Flags().Bool("no-ping", false, "skip host discovery (-Pn) for hosts that block ICMP")
	externalCmd.AddCommand(externalScanCmd)
}
