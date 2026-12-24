package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var vulnCorrelateCmd = &cobra.Command{
	Use:   "correlate",
	Short: "Propagate vulnerability data (CVSS, EPSS, KEV) to matching findings",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("[*] Correlating vulnerabilities to findings...")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		// Step 1: Get distinct CVE IDs from findings
		cveIDs, err := db.ListFindingCVEIDs()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing finding CVE IDs: %v\n", err)
			os.Exit(1)
		}
		if len(cveIDs) == 0 {
			fmt.Println("[+] No findings with CVE IDs found")
			return
		}
		fmt.Printf("[+] Found %d distinct CVE IDs in findings\n", len(cveIDs))

		// Step 2: Get matching vulnerability records
		vulns, err := db.ListVulnerabilitiesByCVEIDs(cveIDs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing vulnerabilities: %v\n", err)
			os.Exit(1)
		}
		if len(vulns) == 0 {
			fmt.Println("[+] No matching vulnerability records found in DB")
			return
		}

		// Step 3: Propagate vuln data to findings
		var totalUpdated int64
		for _, v := range vulns {
			n, err := db.UpdateFindingVulnData(&v)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  error updating findings for %s: %v\n", v.CVEID, err)
				continue
			}
			totalUpdated += n
		}

		fmt.Printf("[+] Correlated %d vulnerabilities, updated %d findings\n",
			len(vulns), totalUpdated)
	},
}

func init() {
	vulnCmd.AddCommand(vulnCorrelateCmd)
}
