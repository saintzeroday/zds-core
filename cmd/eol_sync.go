package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/feed"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var eolSyncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Sync EOL dates for software in DB from endoflife.date",
	Run: func(cmd *cobra.Command, args []string) {
		filePath, _ := cmd.Flags().GetString("file")

		fmt.Println("[*] Syncing EOL data...")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		// Get all software from DB
		allSoftware, err := db.ListSoftwareByTenant(1)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing software: %v\n", err)
			os.Exit(1)
		}
		if len(allSoftware) == 0 {
			fmt.Println("[+] No software in database")
			return
		}
		fmt.Printf("[+] Found %d software records\n", len(allSoftware))

		// Build unique slug set from mapped products
		slugSet := make(map[string]bool)
		for _, sw := range allSoftware {
			slug, _ := feed.MapProductSlug(sw.Name)
			if slug != "" {
				slugSet[slug] = true
			}
		}
		if len(slugSet) == 0 {
			fmt.Println("[+] No software matched known product mappings")
			return
		}

		slugs := make([]string, 0, len(slugSet))
		for slug := range slugSet {
			slugs = append(slugs, slug)
		}
		fmt.Printf("[+] Mapped to %d endoflife.date products: %v\n", len(slugs), slugs)

		// Fetch EOL data
		bundle, source, err := feed.FetchEOLBundle(filePath, slugs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error fetching EOL data: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[+] Loaded EOL data from %s\n", source)

		// Match and update
		var updated, skipped, noMatch int
		assetEOL := make(map[int64]bool) // track assets with EOL software

		for _, sw := range allSoftware {
			slug, strategy := feed.MapProductSlug(sw.Name)
			if slug == "" {
				skipped++
				continue
			}

			cycles, ok := bundle[slug]
			if !ok {
				skipped++
				continue
			}

			cycleKey := feed.ExtractCycle(sw.Version, strategy)
			if cycleKey == "" {
				noMatch++
				continue
			}

			cycle := feed.MatchCycle(cycleKey, cycles)
			if cycle == nil {
				noMatch++
				continue
			}

			eolDate := cycle.EOL
			extDate := cycle.ExtendedSupport

			if eolDate == "" || eolDate == "true" {
				// No specific EOL date available
				if eolDate == "true" {
					eolDate = "1970-01-01" // mark as EOL with placeholder
				} else {
					skipped++
					continue
				}
			}

			if err := db.UpdateSoftwareEOLDate(sw.ID, eolDate, extDate); err != nil {
				fmt.Fprintf(os.Stderr, "  error updating %s %s: %v\n", sw.Name, sw.Version, err)
				continue
			}
			updated++

			// Check if this software is now EOL
			if sw.EOLDate != eolDate {
				assetEOL[sw.AssetID] = true
			}
		}

		// Update asset lifecycle status for assets with EOL software
		var assetsUpdated int
		for assetID := range assetEOL {
			if err := db.UpdateAssetLifecycleStatus(assetID, "eol"); err != nil {
				fmt.Fprintf(os.Stderr, "  error updating asset %d lifecycle: %v\n", assetID, err)
				continue
			}
			assetsUpdated++
		}

		fmt.Printf("[+] EOL sync complete: %d updated, %d skipped, %d no cycle match\n",
			updated, skipped, noMatch)
		if assetsUpdated > 0 {
			fmt.Printf("[+] Marked %d assets as EOL\n", assetsUpdated)
		}
	},
}

func init() {
	eolSyncCmd.Flags().String("file", "", "path to local EOL product bundle JSON (offline mode)")
	eolCmd.AddCommand(eolSyncCmd)
}
