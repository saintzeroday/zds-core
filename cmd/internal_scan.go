package cmd

import "github.com/spf13/cobra"

var internalScanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Run port/service scan (nmap -sV) on internal network",
	Run:   runScan("internal"),
}

func init() {
	internalScanCmd.Flags().String("target", "", "target subnet or host (e.g. 192.168.1.0/24)")
	internalScanCmd.Flags().String("ports", "", "specific ports to scan (e.g. 22,80,443)")
	internalScanCmd.Flags().Bool("no-ping", false, "skip host discovery (-Pn) for hosts that block ICMP")
	internalCmd.AddCommand(internalScanCmd)
}
