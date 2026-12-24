package cmd

import "github.com/spf13/cobra"

var externalDiscoverCmd = &cobra.Command{
	Use:   "discover",
	Short: "Run host discovery scan (nmap -sn) on external network",
	Run:   runDiscover("external"),
}

func init() {
	externalDiscoverCmd.Flags().String("target", "", "target subnet or host (e.g. 10.0.0.0/24)")
	externalDiscoverCmd.Flags().Bool("no-ping", false, "skip host discovery (-Pn) for hosts that block ICMP")
	externalCmd.AddCommand(externalDiscoverCmd)
}
