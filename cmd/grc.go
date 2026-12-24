package cmd

import (
	"fmt"

	"github.com/saintzeroday/zds-core/grc"
	"github.com/spf13/cobra"
)

var grcCmd = &cobra.Command{
	Use:   "grc",
	Short: "Governance, risk & compliance — AI controls and framework summaries",
}

var grcControlsCmd = &cobra.Command{
	Use:   "controls",
	Short: "List the AI security controls catalog",
	Run: func(cmd *cobra.Command, args []string) {
		controls := grc.AIControls()
		fmt.Printf("%-14s %-14s %s\n", "CONTROL", "FAMILY", "TITLE")
		for _, c := range controls {
			fmt.Printf("%-14s %-14s %s\n", c.ControlID, c.Family, c.Title)
		}
		fmt.Printf("\n%d controls\n", len(controls))
	},
}

var grcFrameworksCmd = &cobra.Command{
	Use:   "frameworks",
	Short: "List the frameworks the AI controls are scored against",
	Run: func(cmd *cobra.Command, args []string) {
		for _, f := range grc.AIControlFrameworks() {
			fmt.Println("  " + f)
		}
	},
}

var grcComplianceCmd = &cobra.Command{
	Use:   "compliance",
	Short: "Summarize AI-control coverage against a framework",
	RunE: func(cmd *cobra.Command, args []string) error {
		framework, _ := cmd.Flags().GetString("framework")
		if framework == "" {
			return fmt.Errorf("--framework is required (see `grc frameworks`)")
		}
		s := grc.SummarizeCompliance(grc.AIControls(), framework)
		fmt.Printf("Framework: %s\n", s.Framework)
		fmt.Printf("  total controls:        %d\n", s.TotalControls)
		fmt.Printf("  implemented:           %d\n", s.Implemented)
		fmt.Printf("  partially implemented: %d\n", s.PartiallyImplemented)
		fmt.Printf("  planned:               %d\n", s.Planned)
		fmt.Printf("  compliance:            %.1f%%\n", s.CompliancePercent)
		return nil
	},
}

func init() {
	grcComplianceCmd.Flags().String("framework", "", "framework name (e.g. NIST-AI-RMF)")
	grcCmd.AddCommand(grcControlsCmd, grcFrameworksCmd, grcComplianceCmd)
	rootCmd.AddCommand(grcCmd)
}
