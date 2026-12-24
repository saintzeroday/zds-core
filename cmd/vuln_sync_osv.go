package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/feed"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var vulnSyncOSVCmd = &cobra.Command{
	Use:   "sync-osv",
	Short: "Sync vulnerability data from OSV (Open Source Vulnerabilities)",
	Run: func(cmd *cobra.Command, args []string) {
		filePath, _ := cmd.Flags().GetString("file")
		cveID, _ := cmd.Flags().GetString("cve")

		fmt.Println("[*] Syncing OSV vulnerability data...")
		vulns, source, err := feed.FetchOSV(filePath, cveID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[+] Loaded %d vulnerabilities from %s\n", len(vulns), source)

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		var created, updated, errCount int
		for _, v := range vulns {
			existing, _ := db.GetVulnerabilityByCVE(v.CVEID)
			if _, err := db.UpsertVulnerability(&v); err != nil {
				fmt.Fprintf(os.Stderr, "  error upserting %s: %v\n", v.CVEID, err)
				errCount++
				continue
			}
			if existing != nil {
				updated++
			} else {
				created++
			}
		}

		fmt.Printf("[+] OSV sync complete: %d created, %d updated", created, updated)
		if errCount > 0 {
			fmt.Printf(", %d errors", errCount)
		}
		fmt.Println()
	},
}

func init() {
	vulnSyncOSVCmd.Flags().String("file", "", "path to local OSV JSON (offline mode)")
	vulnSyncOSVCmd.Flags().String("cve", "", "CVE ID to look up (e.g. CVE-2021-44228)")
	vulnCmd.AddCommand(vulnSyncOSVCmd)
}
