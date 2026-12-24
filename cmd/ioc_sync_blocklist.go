package cmd

import (
	"fmt"
	"os"
	"time"

	"github.com/saintzeroday/zds-core/feed"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

// Default blocklist URLs.
var blocklistSources = map[string]string{
	"spamhaus": "https://www.spamhaus.org/drop/drop.txt",
	"dshield":  "https://feeds.dshield.org/block.txt",
	"tor-exit": "https://check.torproject.org/torbulkexitlist",
}

var iocSyncBlocklistCmd = &cobra.Command{
	Use:   "sync-blocklist",
	Short: "Sync IP blocklists (Spamhaus DROP, DShield, Tor exit nodes)",
	Run: func(cmd *cobra.Command, args []string) {
		source, _ := cmd.Flags().GetString("source")
		filePath, _ := cmd.Flags().GetString("file")
		url, _ := cmd.Flags().GetString("url")

		if source == "" {
			fmt.Fprintf(os.Stderr, "error: --source required (spamhaus, dshield, tor-exit)\n")
			os.Exit(1)
		}

		// Determine URL.
		fetchURL := url
		if fetchURL == "" {
			var ok bool
			fetchURL, ok = blocklistSources[source]
			if !ok && filePath == "" {
				fmt.Fprintf(os.Stderr, "error: unknown source %q and no --url or --file given\n", source)
				os.Exit(1)
			}
		}

		fmt.Printf("[*] Syncing %s blocklist...\n", source)
		entries, src, err := feed.FetchBlocklist(fetchURL, filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[+] Loaded %d entries from %s\n", len(entries), src)

		if len(entries) == 0 {
			fmt.Println("[+] No entries to store")
			return
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		now := time.Now()
		var stored, quarantined, errCount int
		for _, entry := range entries {
			tags := "blocklist"
			if entry.Quarantine != "" {
				tags += ",quarantined"
			}
			if _, err := db.UpsertIOC(&model.IOC{
				Type:      "ip",
				Value:     entry.Value,
				Source:    source,
				Severity:  "high",
				FirstSeen: now,
				LastSeen:  now,
				Tags:      tags,
				Active:    entry.Quarantine == "",
			}); err != nil {
				fmt.Fprintf(os.Stderr, "  error storing %s: %v\n", entry.Value, err)
				errCount++
				continue
			}
			stored++
			if entry.Quarantine != "" {
				quarantined++
			}
		}

		fmt.Printf("[+] Blocklist sync complete: %d stored, %d incoming entries quarantined for review", stored, quarantined)
		if errCount > 0 {
			fmt.Printf(", %d errors", errCount)
		}
		fmt.Println()
	},
}

func init() {
	iocSyncBlocklistCmd.Flags().String("source", "", "blocklist source name (spamhaus, dshield, tor-exit)")
	iocSyncBlocklistCmd.Flags().String("file", "", "path to local blocklist file (offline mode)")
	iocSyncBlocklistCmd.Flags().String("url", "", "custom blocklist URL (overrides default for source)")
	iocCmd.AddCommand(iocSyncBlocklistCmd)
}
