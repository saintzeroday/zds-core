package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var threatintelFeedsCmd = &cobra.Command{
	Use:   "feeds",
	Short: "List configured threat feeds",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		feeds, err := db.ListThreatFeeds(tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing feeds: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(feeds)
			return
		}

		if len(feeds) == 0 {
			fmt.Println("No threat feeds configured.")
			return
		}

		fmt.Printf("%-4s %-25s %-12s %-40s %-8s %-8s %-6s\n",
			"ID", "NAME", "TYPE", "URL", "ENABLED", "IOCS", "MINS")
		fmt.Printf("%-4s %-25s %-12s %-40s %-8s %-8s %-6s\n",
			"--", "----", "----", "---", "-------", "----", "----")
		for _, f := range feeds {
			name := f.Name
			if len(name) > 25 {
				name = name[:22] + "..."
			}
			url := f.URL
			if len(url) > 40 {
				url = url[:37] + "..."
			}
			enabled := "no"
			if f.Enabled {
				enabled = "yes"
			}
			fmt.Printf("%-4d %-25s %-12s %-40s %-8s %-8d %-6d\n",
				f.ID, name, f.FeedType, url, enabled, f.IOCCount, f.PollIntervalMinutes)
		}
	},
}

func init() {
	threatintelFeedsCmd.Flags().Bool("json", false, "output as JSON")
	threatintelFeedsCmd.Flags().String("tenant", "default", "tenant slug")
	threatintelCmd.AddCommand(threatintelFeedsCmd)
}
