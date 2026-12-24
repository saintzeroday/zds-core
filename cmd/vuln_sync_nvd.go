package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/feed"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var vulnSyncNVDCmd = &cobra.Command{
	Use:   "sync-nvd",
	Short: "Sync vulnerability data from NVD (National Vulnerability Database)",
	Run: func(cmd *cobra.Command, args []string) {
		filePath, _ := cmd.Flags().GetString("file")
		cveID, _ := cmd.Flags().GetString("cve")
		apiKey, _ := cmd.Flags().GetString("api-key")
		days, _ := cmd.Flags().GetInt("days")

		if filePath == "" && cveID == "" && days == 0 {
			days = 7
		}

		fmt.Println("[*] Syncing NVD vulnerability data...")
		vulns, source, err := feed.FetchNVDContext(cmd.Context(), filePath, cveID, apiKey, days)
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

		fmt.Printf("[+] NVD sync complete: %d created, %d updated", created, updated)
		if errCount > 0 {
			fmt.Printf(", %d errors", errCount)
		}
		fmt.Println()
	},
}

func init() {
	vulnSyncNVDCmd.Flags().String("file", "", "path to local NVD JSON response (offline mode)")
	vulnSyncNVDCmd.Flags().String("cve", "", "single CVE ID to look up (e.g. CVE-2021-44228)")
	vulnSyncNVDCmd.Flags().String("api-key", "", "NVD API key for higher rate limits")
	vulnSyncNVDCmd.Flags().Int("days", 0, "fetch CVEs modified in last N days (default 7)")
	vulnCmd.AddCommand(vulnSyncNVDCmd)
}
