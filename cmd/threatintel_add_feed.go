package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var threatintelAddFeedCmd = &cobra.Command{
	Use:   "add-feed",
	Short: "Add a threat intelligence feed",
	Run: func(cmd *cobra.Command, args []string) {
		name, _ := cmd.Flags().GetString("name")
		feedType, _ := cmd.Flags().GetString("type")
		url, _ := cmd.Flags().GetString("url")
		interval, _ := cmd.Flags().GetInt("interval")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		if name == "" {
			fmt.Fprintln(os.Stderr, "error: --name is required")
			os.Exit(1)
		}
		if feedType == "" {
			fmt.Fprintln(os.Stderr, "error: --type is required")
			os.Exit(1)
		}
		if url == "" {
			fmt.Fprintln(os.Stderr, "error: --url is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		id, err := db.InsertThreatFeed(tid, name, feedType, url, "", interval)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error adding feed: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Added threat feed %q (id=%d)\n", name, id)
	},
}

func init() {
	threatintelAddFeedCmd.Flags().String("name", "", "feed name (required)")
	threatintelAddFeedCmd.Flags().String("type", "", "feed type: taxii, stix_file, misp, otx, json, csv, rss, ip_list")
	threatintelAddFeedCmd.Flags().String("url", "", "feed URL (required)")
	threatintelAddFeedCmd.Flags().Int("interval", 60, "poll interval in minutes")
	threatintelAddFeedCmd.Flags().String("tenant", "default", "tenant slug")
	threatintelCmd.AddCommand(threatintelAddFeedCmd)
}
