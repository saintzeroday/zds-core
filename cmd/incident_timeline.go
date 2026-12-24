package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var incidentTimelineCmd = &cobra.Command{
	Use:   "timeline",
	Short: "Show incident timeline",
	Run: func(cmd *cobra.Command, args []string) {
		incidentID, _ := cmd.Flags().GetInt64("id")
		asJSON, _ := cmd.Flags().GetBool("json")

		if incidentID == 0 {
			fmt.Fprintln(os.Stderr, "error: --id is required")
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

		entries, err := db.ListTimelineEntries(incidentID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing timeline: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(entries)
			return
		}

		fmt.Printf("Timeline for incident %d: %s\n\n", inc.ID, inc.Title)

		if len(entries) == 0 {
			fmt.Println("No timeline entries.")
			return
		}

		fmt.Printf("%-20s %-12s %-18s %s\n", "TIMESTAMP", "ACTOR", "ACTION", "DESCRIPTION")
		fmt.Printf("%-20s %-12s %-18s %s\n", "---------", "-----", "------", "-----------")
		for _, e := range entries {
			desc := e.Description
			if len(desc) > 60 {
				desc = desc[:57] + "..."
			}
			fmt.Printf("%-20s %-12s %-18s %s\n",
				e.Timestamp.Format("2006-01-02 15:04:05"), e.Actor, e.Action, desc)
		}
	},
}

func init() {
	incidentTimelineCmd.Flags().Int64("id", 0, "incident ID (required)")
	incidentTimelineCmd.Flags().Bool("json", false, "output as JSON")
	incidentCmd.AddCommand(incidentTimelineCmd)
}
