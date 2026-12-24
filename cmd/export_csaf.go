package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	xport "github.com/saintzeroday/zds-core/export"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var exportCSAFCmd = &cobra.Command{
	Use:   "csaf",
	Short: "Export CSAF 2.0 vulnerability advisory (VEX)",
	Run: func(cmd *cobra.Command, args []string) {
		output, _ := cmd.Flags().GetString("output")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		// Get CVE IDs from findings
		cveIDs, err := db.ListFindingCVEIDs()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing CVE IDs: %v\n", err)
			os.Exit(1)
		}

		if len(cveIDs) == 0 {
			fmt.Fprintln(os.Stderr, "No CVE findings in database. Run scans and vuln sync first.")
			os.Exit(1)
		}

		// Get vulnerability records
		vulns, err := db.ListVulnerabilitiesByCVEIDs(cveIDs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing vulnerabilities: %v\n", err)
			os.Exit(1)
		}

		// Get findings with asset context
		findingRows, err := db.ListFindingsFiltered(1, "", "", "", "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing findings: %v\n", err)
			os.Exit(1)
		}

		var findingsWithAsset []xport.FindingWithAsset
		for _, r := range findingRows {
			if r.Finding.CVEID == "" {
				continue
			}
			findingsWithAsset = append(findingsWithAsset, xport.FindingWithAsset{
				Finding: r.Finding,
				AssetIP: r.AssetIP,
			})
		}

		// A CVE can sit on a finding (e.g. imported from a Nuclei/Nessus scan)
		// without a row in the vulnerabilities table yet (vuln sync not run). Those
		// would silently drop out of the advisory, so synthesize a stub vulnerability
		// from the finding's own data for any finding-CVE the table doesn't cover.
		covered := make(map[string]bool, len(vulns))
		for _, v := range vulns {
			covered[v.CVEID] = true
		}
		for _, fa := range findingsWithAsset {
			f := fa.Finding
			if covered[f.CVEID] {
				continue
			}
			covered[f.CVEID] = true
			vulns = append(vulns, model.Vulnerability{
				CVEID:        f.CVEID,
				Title:        f.Title,
				CVSSv3Score:  f.CVSSBaseScore,
				CVSSv3Vector: f.CVSSBaseVector,
			})
		}

		// Build asset map
		assetMap := make(map[int64]xport.AssetInfo)
		summaries, err := db.ListAssetSummaries(1, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing assets: %v\n", err)
			os.Exit(1)
		}
		for _, s := range summaries {
			assetMap[s.AssetID] = xport.AssetInfo{
				ID:        s.AssetID,
				IPAddress: s.IPAddress,
				Hostname:  s.Hostname,
				Context:   s.Context,
			}
		}

		doc := xport.GenerateCSAF(vulns, findingsWithAsset, assetMap)

		data, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error encoding CSAF: %v\n", err)
			os.Exit(1)
		}

		if output != "" {
			if err := os.WriteFile(output, data, 0o600); err != nil {
				fmt.Fprintf(os.Stderr, "error writing file: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("[+] CSAF advisory written to %s (%d vulnerabilities)\n", output, len(doc.Vulnerabilities))
		} else {
			os.Stdout.Write(data)
			fmt.Fprintln(os.Stdout)
		}
	},
}

func init() {
	exportCSAFCmd.Flags().String("output", "", "output file path (default: stdout)")
	exportCmd.AddCommand(exportCSAFCmd)
}
