package cmd

import "github.com/spf13/cobra"

var iocCmd = &cobra.Command{
	Use:   "ioc",
	Short: "Indicator of Compromise (IOC) management commands",
}

func init() {
	rootCmd.AddCommand(iocCmd)
}
