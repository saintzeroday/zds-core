package cmd

import "github.com/spf13/cobra"

var internalDiscoverCmd = &cobra.Command{
	Use:   "discover",
	Short: "Run host discovery scan (nmap -sn) on internal network",
	Run:   runDiscover("internal"),
}

func init() {
	internalDiscoverCmd.Flags().String("target", "", "target subnet or host (e.g. 192.168.1.0/24)")
	internalDiscoverCmd.Flags().Bool("no-ping", false, "skip host discovery (-Pn) for hosts that block ICMP")
	internalCmd.AddCommand(internalDiscoverCmd)
}
