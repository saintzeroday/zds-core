package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/feed"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var vulnSyncTalosCmd = &cobra.Command{
	Use:   "sync-talos",
	Short: "Sync threat intel from Cisco Talos RSS feed",
	Run: func(cmd *cobra.Command, args []string) {
		filePath, _ := cmd.Flags().GetString("file")

		fmt.Println("[*] Syncing Cisco Talos threat intelligence...")
		articles, source, err := feed.FetchTalos(filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}

		cves := feed.ExtractAllCVEs(articles)
		ips, domains, hashes := feed.ExtractAllIOCs(articles)
		ttps := feed.ExtractAllTTPs(articles)

		fmt.Printf("[+] Parsed %d articles from %s\n", len(articles), source)
		fmt.Printf("[+] Extracted: %d CVEs, %d IPs, %d domains, %d hashes, %d TTPs\n",
			len(cves), len(ips), len(domains), len(hashes), len(ttps))

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		iocStored := storeIOCs(db, "talos", ips, domains, hashes)
		fmt.Printf("[+] Stored %d IOCs in database\n", iocStored)

		if len(cves) == 0 {
			fmt.Println("[+] No CVEs to tag in vulnerability DB")
			return
		}

		tagged, notFound := tagCVEs(db, cves, "talos")
		fmt.Printf("[+] Talos sync complete: %d CVEs tagged, %d not in DB\n",
			tagged, notFound)
	},
}

func init() {
	vulnSyncTalosCmd.Flags().String("file", "", "path to local Talos RSS XML (offline mode)")
	vulnCmd.AddCommand(vulnSyncTalosCmd)
}
