package cmd

import (
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/saintzeroday/zds-core/edrshield"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var edrShieldAlertsCmd = &cobra.Command{
	Use:   "alerts",
	Short: "List EDR Shield alerts",
	RunE: func(cmd *cobra.Command, _ []string) error {
		db, err := store.Open(dbPath)
		if err != nil {
			return err
		}
		defer db.Close()

		severity, _ := cmd.Flags().GetString("severity")
		unacked, _ := cmd.Flags().GetBool("unacked")

		var alerts []edrshield.ShieldAlert

		switch {
		case unacked:
			alerts, err = db.ListUnacknowledgedShieldAlerts(1)
		case severity != "":
			alerts, err = db.ListShieldAlertsBySeverity(1, severity)
		default:
			alerts, err = db.ListShieldAlerts(1)
		}
		if err != nil {
			return err
		}

		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tSEVERITY\tTHREAT\tHOSTNAME\tRISK\tACKED\tTIME")
		for _, a := range alerts {
			acked := "no"
			if a.Acknowledged {
				acked = "yes"
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%.0f\t%s\t%s\n",
				a.ID, a.Severity, a.ThreatType, a.Hostname,
				a.RiskScore, acked, a.CreatedAt.Format("2006-01-02 15:04"))
		}
		w.Flush()

		fmt.Printf("\nTotal: %d alerts\n", len(alerts))
		return nil
	},
}

func init() {
	edrShieldCmd.AddCommand(edrShieldAlertsCmd)
	edrShieldAlertsCmd.Flags().String("severity", "", "filter by severity")
	edrShieldAlertsCmd.Flags().Bool("unacked", false, "show only unacknowledged alerts")
}
