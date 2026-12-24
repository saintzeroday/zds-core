package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/feed"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var vulnSyncUnit42Cmd = &cobra.Command{
	Use:   "sync-unit42",
	Short: "Sync threat intel from Unit 42 (Palo Alto Networks) RSS feed",
	Run: func(cmd *cobra.Command, args []string) {
		filePath, _ := cmd.Flags().GetString("file")

		fmt.Println("[*] Syncing Unit 42 threat intelligence...")
		articles, source, err := feed.FetchUnit42(filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}

		cves := feed.ExtractCVEs(articles)
		ips, domains, hashes := feed.ExtractIOCs(articles)
		ttps := feed.ExtractTTPs(articles)

		fmt.Printf("[+] Parsed %d articles from %s\n", len(articles), source)
		fmt.Printf("[+] Extracted: %d CVEs, %d IPs, %d domains, %d hashes, %d TTPs\n",
			len(cves), len(ips), len(domains), len(hashes), len(ttps))

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		iocStored := storeIOCs(db, "unit42", ips, domains, hashes)
		fmt.Printf("[+] Stored %d IOCs in database\n", iocStored)

		if len(cves) == 0 {
			fmt.Println("[+] No CVEs to tag in vulnerability DB")
			return
		}

		tagged, notFound := tagCVEs(db, cves, "unit42")
		fmt.Printf("[+] Unit 42 sync complete: %d CVEs tagged, %d not in DB\n",
			tagged, notFound)
	},
}

func init() {
	vulnSyncUnit42Cmd.Flags().String("file", "", "path to local Unit 42 RSS XML (offline mode)")
	vulnCmd.AddCommand(vulnSyncUnit42Cmd)
}
