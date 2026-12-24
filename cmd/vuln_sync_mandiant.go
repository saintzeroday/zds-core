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

var vulnSyncMandiantCmd = &cobra.Command{
	Use:   "sync-mandiant",
	Short: "Sync threat intel from Mandiant RSS feed",
	Run: func(cmd *cobra.Command, args []string) {
		filePath, _ := cmd.Flags().GetString("file")

		fmt.Println("[*] Syncing Mandiant threat intelligence...")
		articles, source, err := feed.FetchMandiant(filePath)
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

		iocStored := storeIOCs(db, "mandiant", ips, domains, hashes)
		fmt.Printf("[+] Stored %d IOCs in database\n", iocStored)

		if len(cves) == 0 {
			fmt.Println("[+] No CVEs to tag in vulnerability DB")
			return
		}

		tagged, notFound := tagCVEs(db, cves, "mandiant")
		fmt.Printf("[+] Mandiant sync complete: %d CVEs tagged, %d not in DB\n",
			tagged, notFound)
	},
}

func init() {
	vulnSyncMandiantCmd.Flags().String("file", "", "path to local Mandiant RSS XML (offline mode)")
	vulnCmd.AddCommand(vulnSyncMandiantCmd)
}

// storeIOCs persists extracted IOCs to the database. Shared by all feed sync commands.
func storeIOCs(db *store.DB, source string, ips, domains, hashes []string) int {
	now := time.Now()
	var stored int
	for _, ip := range ips {
		if _, err := db.UpsertIOC(&model.IOC{
			Type: "ip", Value: ip, Source: source,
			Severity: "medium", FirstSeen: now, LastSeen: now, Active: true,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "  error storing IOC ip %s: %v\n", ip, err)
			continue
		}
		stored++
	}
	for _, d := range domains {
		if _, err := db.UpsertIOC(&model.IOC{
			Type: "domain", Value: d, Source: source,
			Severity: "medium", FirstSeen: now, LastSeen: now, Active: true,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "  error storing IOC domain %s: %v\n", d, err)
			continue
		}
		stored++
	}
	for _, h := range hashes {
		if _, err := db.UpsertIOC(&model.IOC{
			Type: "hash", Value: h, Source: source,
			Severity: "medium", FirstSeen: now, LastSeen: now, Active: true,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "  error storing IOC hash: %v\n", err)
			continue
		}
		stored++
	}
	return stored
}

// tagCVEs adds a threat intel source tag to each CVE in the database.
func tagCVEs(db *store.DB, cves []string, source string) (tagged, notFound int) {
	for _, cveID := range cves {
		found, err := db.AddThreatIntelSource(cveID, source)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  error tagging %s: %v\n", cveID, err)
			continue
		}
		if found {
			tagged++
		} else {
			notFound++
		}
	}
	return
}
