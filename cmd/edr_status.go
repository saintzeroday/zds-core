package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/edr/wazuh"
	"github.com/spf13/cobra"
)

var edrStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show Wazuh manager status and agent overview",
	RunE:  runEDRStatus,
}

func init() {
	edrCmd.AddCommand(edrStatusCmd)
	edrStatusCmd.Flags().String("url", "", "Wazuh Manager API URL (e.g. https://localhost:55000)")
	edrStatusCmd.Flags().String("user", "admin", "Wazuh API user")
	edrStatusCmd.Flags().String("password", "", "Wazuh API password")
	edrStatusCmd.Flags().Bool("insecure", false, "skip TLS verification for Wazuh API")
	_ = edrStatusCmd.MarkFlagRequired("url")
	_ = edrStatusCmd.MarkFlagRequired("password")
}

func runEDRStatus(cmd *cobra.Command, _ []string) error {
	url, _ := cmd.Flags().GetString("url")
	user, _ := cmd.Flags().GetString("user")
	password, _ := cmd.Flags().GetString("password")
	insecure, _ := cmd.Flags().GetBool("insecure")

	client := wazuh.NewClient(url, user, password, insecure)

	fmt.Fprintf(os.Stderr, "[*] connecting to %s...\n", url)
	if err := client.Authenticate(); err != nil {
		return fmt.Errorf("wazuh authentication failed: %w", err)
	}
	fmt.Fprintf(os.Stderr, "[*] authenticated\n")

	// Manager daemon status
	status, err := client.ManagerStatus()
	if err != nil {
		return fmt.Errorf("getting manager status: %w", err)
	}

	fmt.Println("\n=== Wazuh Manager Daemons ===")
	for _, d := range status.Data.AffectedItems {
		fmt.Printf("  %-25s %s\n", d.Daemon, d.Status)
	}

	// Agent overview
	summary, err := client.AgentOverview()
	if err != nil {
		return fmt.Errorf("getting agent summary: %w", err)
	}

	fmt.Println("\n=== Agent Overview ===")
	fmt.Printf("  Active:         %d\n", summary.Active)
	fmt.Printf("  Disconnected:   %d\n", summary.Disconnected)
	fmt.Printf("  Never connected: %d\n", summary.NeverConn)
	fmt.Printf("  Total:          %d\n", summary.Total)

	return nil
}
