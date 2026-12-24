package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/itdr"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var itdrAlertsCmd = &cobra.Command{
	Use:   "alerts",
	Short: "List identity alerts",
	RunE:  runITDRAlerts,
}

func init() {
	itdrCmd.AddCommand(itdrAlertsCmd)
	itdrAlertsCmd.Flags().String("user", "", "filter by user ID")
	itdrAlertsCmd.Flags().String("severity", "", "filter by severity (critical, high, medium, low)")
	itdrAlertsCmd.Flags().Bool("unacknowledged", false, "show only unacknowledged alerts")
	itdrAlertsCmd.Flags().Bool("json", false, "output results as JSON")
	itdrAlertsCmd.Flags().String("tenant", "default", "tenant slug")
}

func runITDRAlerts(cmd *cobra.Command, _ []string) error {
	userID, _ := cmd.Flags().GetString("user")
	severity, _ := cmd.Flags().GetString("severity")
	unack, _ := cmd.Flags().GetBool("unacknowledged")
	asJSON, _ := cmd.Flags().GetBool("json")
	tenantSlug, _ := cmd.Flags().GetString("tenant")

	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()

	tenant, err := db.GetTenantBySlug(tenantSlug)
	if err != nil {
		return fmt.Errorf("tenant %q not found: %w", tenantSlug, err)
	}

	var alerts []itdr.IdentityAlert
	switch {
	case unack:
		alerts, err = db.ListUnacknowledgedAlerts(tenant.ID)
	case userID != "":
		alerts, err = db.ListIdentityAlertsByUser(tenant.ID, userID)
	case severity != "":
		alerts, err = db.ListIdentityAlertsBySeverity(tenant.ID, severity)
	default:
		alerts, err = db.ListIdentityAlerts(tenant.ID)
	}
	if err != nil {
		return fmt.Errorf("listing alerts: %w", err)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(alerts)
	}

	if len(alerts) == 0 {
		fmt.Println("No identity alerts found.")
		return nil
	}

	fmt.Printf("\n%-6s %-20s %-22s %-10s %-6s %-40s %s\n",
		"ID", "User", "Threat", "Severity", "Ack", "Description", "Time")
	fmt.Println("------ -------------------- ---------------------- ---------- ------ ---------------------------------------- --------------------")
	for _, a := range alerts {
		ack := "no"
		if a.Acknowledged {
			ack = "yes"
		}
		fmt.Printf("%-6d %-20s %-22s %-10s %-6s %-40s %s\n",
			a.ID, truncate(a.UserID, 20), truncate(a.ThreatType, 22),
			a.Severity, ack, truncate(a.Description, 40),
			a.CreatedAt.Format("2006-01-02 15:04"))
	}
	fmt.Printf("\nTotal: %d alerts\n", len(alerts))

	// Show evidence for unacknowledged critical/high
	for _, a := range alerts {
		if a.Acknowledged || (a.Severity != "critical" && a.Severity != "high") {
			continue
		}
		if len(a.Evidence) > 0 {
			fmt.Printf("\n[%s] Alert %d — %s:\n", severityTag(a.Severity), a.ID, a.ThreatType)
			for _, e := range a.Evidence {
				fmt.Printf("  - %s\n", e)
			}
		}
	}

	return nil
}
