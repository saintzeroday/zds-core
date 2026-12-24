package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/feed"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var vulnSyncEPSSCmd = &cobra.Command{
	Use:   "sync-epss",
	Short: "Sync EPSS (Exploit Prediction Scoring System) scores",
	Run: func(cmd *cobra.Command, args []string) {
		filePath, _ := cmd.Flags().GetString("file")

		fmt.Println("[*] Syncing EPSS scores...")
		records, source, err := feed.FetchEPSS(filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[+] Loaded %d EPSS records from %s\n", len(records), source)

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		var updated, skipped int
		for _, r := range records {
			ok, err := db.UpdateEPSS(r.CVEID, r.Score, r.Percentile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  error updating %s: %v\n", r.CVEID, err)
				continue
			}
			if ok {
				updated++
			} else {
				skipped++
			}
		}

		fmt.Printf("[+] EPSS sync complete: updated %d of %d (skipped %d not in DB)\n",
			updated, len(records), skipped)
	},
}

func init() {
	vulnSyncEPSSCmd.Flags().String("file", "", "path to local EPSS CSV or CSV.GZ (offline mode)")
	vulnCmd.AddCommand(vulnSyncEPSSCmd)
}
