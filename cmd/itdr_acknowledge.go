package cmd

import (
	"fmt"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var itdrAcknowledgeCmd = &cobra.Command{
	Use:   "acknowledge",
	Short: "Acknowledge an identity alert",
	RunE:  runITDRAcknowledge,
}

func init() {
	itdrCmd.AddCommand(itdrAcknowledgeCmd)
	itdrAcknowledgeCmd.Flags().Int64("id", 0, "alert ID to acknowledge")
	itdrAcknowledgeCmd.Flags().String("by", "", "user acknowledging the alert")
	_ = itdrAcknowledgeCmd.MarkFlagRequired("id")
	_ = itdrAcknowledgeCmd.MarkFlagRequired("by")
}

func runITDRAcknowledge(cmd *cobra.Command, _ []string) error {
	alertID, _ := cmd.Flags().GetInt64("id")
	by, _ := cmd.Flags().GetString("by")

	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()

	// Verify alert exists
	alert, err := db.GetIdentityAlert(alertID, 1)
	if err != nil {
		return fmt.Errorf("fetching alert: %w", err)
	}
	if alert == nil {
		return fmt.Errorf("alert %d not found", alertID)
	}
	if alert.Acknowledged {
		fmt.Printf("[*] alert %d already acknowledged by %s\n", alertID, alert.AcknowledgedBy)
		return nil
	}

	if err := db.AcknowledgeIdentityAlert(alertID, by, 1); err != nil {
		return fmt.Errorf("acknowledging alert: %w", err)
	}

	fmt.Printf("[+] alert %d acknowledged by %s\n", alertID, by)
	return nil
}
