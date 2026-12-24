package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/itdr"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var itdrEventsCmd = &cobra.Command{
	Use:   "events",
	Short: "List identity events",
	RunE:  runITDREvents,
}

func init() {
	itdrCmd.AddCommand(itdrEventsCmd)
	itdrEventsCmd.Flags().String("user", "", "filter by user ID")
	itdrEventsCmd.Flags().Int("limit", 50, "maximum number of events to display")
	itdrEventsCmd.Flags().Bool("json", false, "output results as JSON")
	itdrEventsCmd.Flags().String("tenant", "default", "tenant slug")
}

func runITDREvents(cmd *cobra.Command, _ []string) error {
	userID, _ := cmd.Flags().GetString("user")
	limit, _ := cmd.Flags().GetInt("limit")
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

	var events []itdr.IdentityEvent
	if userID != "" {
		events, err = db.ListIdentityEventsByUser(tenant.ID, userID, limit)
	} else {
		events, err = db.ListIdentityEventsLimited(tenant.ID, limit)
	}
	if err != nil {
		return fmt.Errorf("listing events: %w", err)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(events)
	}

	if len(events) == 0 {
		fmt.Println("No identity events found.")
		return nil
	}

	fmt.Printf("\n%-6s %-16s %-16s %-18s %-20s %-8s %-16s %s\n",
		"ID", "User", "Username", "Category", "Action", "OK", "Source IP", "Time")
	fmt.Println("------ ---------------- ---------------- ------------------ -------------------- -------- ---------------- --------------------")
	for _, e := range events {
		ok := "yes"
		if !e.Success {
			ok := "no"
			_ = ok
		}
		if !e.Success {
			ok = "no"
		}
		fmt.Printf("%-6d %-16s %-16s %-18s %-20s %-8s %-16s %s\n",
			e.ID, truncate(e.UserID, 16), truncate(e.Username, 16),
			truncate(e.Category, 18), truncate(e.Action, 20), ok,
			truncate(e.SourceIP, 16), e.Timestamp.Format("2006-01-02 15:04"))
	}
	fmt.Printf("\nShowing: %d events\n", len(events))

	return nil
}
