package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var diamondThreadsCmd = &cobra.Command{
	Use:   "threads",
	Short: "List activity threads",
	Run: func(cmd *cobra.Command, args []string) {
		status, _ := cmd.Flags().GetString("status")
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		var threads []store.ActivityThreadRow

		if status == "active" {
			threads, err = db.ListActiveThreads(tid)
		} else {
			threads, err = db.ListActivityThreads(tid)
			if status != "" {
				var filtered []store.ActivityThreadRow
				for _, th := range threads {
					if th.Status == status {
						filtered = append(filtered, th)
					}
				}
				threads = filtered
			}
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing threads: %v\n", err)
			os.Exit(1)
		}

		if threads == nil {
			threads = []store.ActivityThreadRow{}
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(threads)
			return
		}

		fmt.Printf("%-4s %-25s %-15s %-10s %-6s %-20s %-20s\n", "ID", "Name", "Adversary", "Status", "Events", "First Seen", "Last Seen")
		fmt.Println("---- ------------------------- --------------- ---------- ------ -------------------- --------------------")
		for _, th := range threads {
			name := th.Name
			if len(name) > 25 {
				name = name[:22] + "..."
			}
			fmt.Printf("%-4d %-25s %-15s %-10s %-6d %-20s %-20s\n",
				th.ID, name, th.Adversary, th.Status, th.EventCount,
				th.FirstSeen.Format("2006-01-02 15:04"),
				th.LastSeen.Format("2006-01-02 15:04"))
		}
		fmt.Printf("\nTotal: %d threads\n", len(threads))
	},
}

func init() {
	diamondThreadsCmd.Flags().String("status", "", "filter by status (active, contained, resolved)")
	diamondThreadsCmd.Flags().Bool("json", false, "output as JSON")
	diamondThreadsCmd.Flags().String("tenant", "default", "tenant slug")
	diamondCmd.AddCommand(diamondThreadsCmd)
}
