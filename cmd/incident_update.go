package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/incident"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var incidentUpdateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update incident status",
	Run: func(cmd *cobra.Command, args []string) {
		incidentID, _ := cmd.Flags().GetInt64("id")
		status, _ := cmd.Flags().GetString("status")

		if incidentID == 0 {
			fmt.Fprintln(os.Stderr, "error: --id is required")
			os.Exit(1)
		}
		if status == "" {
			fmt.Fprintln(os.Stderr, "error: --status is required")
			os.Exit(1)
		}

		if !incident.ValidStatus(status) {
			fmt.Fprintf(os.Stderr, "error: invalid status %q\n", status)
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		inc, err := db.GetIncident(incidentID, 1)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting incident: %v\n", err)
			os.Exit(1)
		}
		if inc == nil {
			fmt.Fprintf(os.Stderr, "error: incident %d not found\n", incidentID)
			os.Exit(1)
		}

		if !incident.ValidTransition(inc.Status, status) {
			fmt.Fprintf(os.Stderr, "error: invalid transition from %q to %q\n", inc.Status, status)
			os.Exit(1)
		}

		if err := db.UpdateIncidentStatus(incidentID, 1, status); err != nil {
			fmt.Fprintf(os.Stderr, "error updating incident: %v\n", err)
			os.Exit(1)
		}

		// Record status change in timeline.
		desc := fmt.Sprintf("status changed from %s to %s", inc.Status, status)
		if _, err := db.InsertTimelineEntry(incidentID, "cli", "status_change", desc); err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to create timeline entry: %v\n", err)
		}

		fmt.Printf("Updated incident %d: %s -> %s\n", incidentID, inc.Status, status)
	},
}

func init() {
	incidentUpdateCmd.Flags().Int64("id", 0, "incident ID (required)")
	incidentUpdateCmd.Flags().String("status", "", "new status: open, investigating, containing, eradicating, recovering, resolved, closed (required)")
	incidentCmd.AddCommand(incidentUpdateCmd)
}
