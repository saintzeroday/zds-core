package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var diamondCreateEventCmd = &cobra.Command{
	Use:   "create-event",
	Short: "Create a diamond model event manually",
	Run: func(cmd *cobra.Command, args []string) {
		threadID, _ := cmd.Flags().GetInt64("thread")
		phase, _ := cmd.Flags().GetString("phase")
		adversary, _ := cmd.Flags().GetString("adversary")
		infrastructure, _ := cmd.Flags().GetString("infrastructure")
		capability, _ := cmd.Flags().GetString("capability")
		victim, _ := cmd.Flags().GetString("victim")
		techniques, _ := cmd.Flags().GetString("techniques")
		notes, _ := cmd.Flags().GetString("notes")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		if phase == "" || adversary == "" || capability == "" || victim == "" {
			fmt.Fprintln(os.Stderr, "error: --phase, --adversary, --capability, and --victim are required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		var techIDs []string
		if techniques != "" {
			techIDs = strings.Split(techniques, ",")
		}
		techJSON, _ := json.Marshal(techIDs)
		if techIDs == nil {
			techJSON = []byte("[]")
		}

		id, err := db.InsertDiamondEvent(
			tid, threadID, time.Now(), phase, adversary,
			infrastructure, capability, victim, string(techJSON),
			"manual", 0, 0.8, notes, "analyst",
		)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating event: %v\n", err)
			os.Exit(1)
		}

		// Update thread timestamps if linked to a thread.
		if threadID > 0 {
			_ = db.UpdateThreadTimestamps(threadID, tid)
		}

		fmt.Printf("Diamond event created: id=%d\n", id)
	},
}

func init() {
	diamondCreateEventCmd.Flags().Int64("thread", 0, "thread ID to attach event to")
	diamondCreateEventCmd.Flags().String("phase", "", "kill chain phase (required)")
	diamondCreateEventCmd.Flags().String("adversary", "", "adversary name (required)")
	diamondCreateEventCmd.Flags().String("infrastructure", "", "infrastructure (IP, domain, etc.)")
	diamondCreateEventCmd.Flags().String("capability", "", "capability used (required)")
	diamondCreateEventCmd.Flags().String("victim", "", "victim host/user (required)")
	diamondCreateEventCmd.Flags().String("techniques", "", "comma-separated MITRE technique IDs")
	diamondCreateEventCmd.Flags().String("notes", "", "analyst notes")
	diamondCreateEventCmd.Flags().String("tenant", "default", "tenant slug")
	diamondCmd.AddCommand(diamondCreateEventCmd)
}
