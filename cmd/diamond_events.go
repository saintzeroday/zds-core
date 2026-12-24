package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var diamondEventsCmd = &cobra.Command{
	Use:   "events",
	Short: "List diamond model events",
	Run: func(cmd *cobra.Command, args []string) {
		threadID, _ := cmd.Flags().GetInt64("thread")
		phase, _ := cmd.Flags().GetString("phase")
		adversary, _ := cmd.Flags().GetString("adversary")
		limit, _ := cmd.Flags().GetInt("limit")
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		var events []store.DiamondEventRow

		switch {
		case threadID > 0:
			events, err = db.ListDiamondEventsByThread(threadID, tid)
		case phase != "":
			events, err = db.ListDiamondEventsByPhase(tid, phase)
		case adversary != "":
			events, err = db.ListDiamondEventsByAdversary(tid, adversary)
		default:
			events, err = db.ListDiamondEvents(tid, limit)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing events: %v\n", err)
			os.Exit(1)
		}

		if events == nil {
			events = []store.DiamondEventRow{}
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(events)
			return
		}

		fmt.Printf("%-4s %-20s %-15s %-20s %-20s %-15s\n", "ID", "Phase", "Adversary", "Capability", "Victim", "Source")
		fmt.Println("---- -------------------- --------------- -------------------- -------------------- ---------------")
		for _, e := range events {
			cap := e.Capability
			if len(cap) > 20 {
				cap = cap[:17] + "..."
			}
			victim := e.Victim
			if len(victim) > 20 {
				victim = victim[:17] + "..."
			}
			fmt.Printf("%-4d %-20s %-15s %-20s %-20s %-15s\n",
				e.ID, e.Phase, e.Adversary, cap, victim, e.SourceType)
		}
		fmt.Printf("\nTotal: %d events\n", len(events))
	},
}

func init() {
	diamondEventsCmd.Flags().Int64("thread", 0, "filter by thread ID")
	diamondEventsCmd.Flags().String("phase", "", "filter by kill chain phase")
	diamondEventsCmd.Flags().String("adversary", "", "filter by adversary name")
	diamondEventsCmd.Flags().Int("limit", 50, "max events to return")
	diamondEventsCmd.Flags().Bool("json", false, "output as JSON")
	diamondEventsCmd.Flags().String("tenant", "default", "tenant slug")
	diamondCmd.AddCommand(diamondEventsCmd)
}
