package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	xport "github.com/saintzeroday/zds-core/export"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var exportOSCALCmd = &cobra.Command{
	Use:   "oscal",
	Short: "Export OSCAL compliance documents (SSP, Assessment Results, POA&M)",
	Long: `Generate OSCAL 1.1.2 machine-readable compliance documents from ZDS scan data.

Supported frameworks:
  nist-171  NIST SP 800-171 Rev 2 (default)
  cmmc-l2   CMMC Level 2

Document types (--type):
  ssp    System Security Plan
  ar     Assessment Results
  poam   Plan of Action & Milestones
  all    All three documents (default)`,
	Run: func(cmd *cobra.Command, args []string) {
		output, _ := cmd.Flags().GetString("output")
		framework, _ := cmd.Flags().GetString("framework")
		docType, _ := cmd.Flags().GetString("type")
		systemName, _ := cmd.Flags().GetString("system-name")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tenantID := resolveTenantID(db, tenantSlug)

		// Get compliance stats and run control assessment
		stats, err := db.GetComplianceStats(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting compliance stats: %v\n", err)
			os.Exit(1)
		}

		checks := assessControls(stats)
		var controls []xport.ComplianceControl
		for _, c := range checks {
			controls = append(controls, xport.ComplianceControl{
				ControlID:    c.ControlID,
				CMMCPractice: c.CMMCPractice,
				Title:        c.Title,
				Status:       c.Status,
				Details:      c.Details,
				Gaps:         c.Gaps,
			})
		}

		// Get assets
		assets, err := db.ListAssets("", tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing assets: %v\n", err)
			os.Exit(1)
		}

		// Get findings
		findings, err := db.ListFindingsByTenant(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing findings: %v\n", err)
			os.Exit(1)
		}

		// Get vulnerabilities
		cveIDs, err := db.ListFindingCVEIDs()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing CVE IDs: %v\n", err)
			os.Exit(1)
		}

		vulns, err := db.ListVulnerabilitiesByCVEIDs(cveIDs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing vulnerabilities: %v\n", err)
			os.Exit(1)
		}

		if docType == "" {
			docType = "all"
		}

		input := xport.OSCALInput{
			Framework:  framework,
			SystemName: systemName,
			TenantID:   tenantID,
			Assets:     assets,
			Findings:   findings,
			Vulns:      vulns,
			Controls:   controls,
			DocType:    docType,
		}

		doc := xport.GenerateOSCAL(input)

		data, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error encoding OSCAL: %v\n", err)
			os.Exit(1)
		}

		if output != "" {
			if err := os.WriteFile(output, data, 0o600); err != nil {
				fmt.Fprintf(os.Stderr, "error writing file: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("[+] OSCAL %s written to %s (%d assets, %d findings, %d controls)\n",
				docType, output, len(assets), len(findings), len(controls))
		} else {
			os.Stdout.Write(data)
			fmt.Fprintln(os.Stdout)
		}
	},
}

func init() {
	exportOSCALCmd.Flags().String("output", "", "output file path (default: stdout)")
	exportOSCALCmd.Flags().String("framework", "nist-171", "compliance framework (nist-171, cmmc-l2)")
	exportOSCALCmd.Flags().String("type", "all", "document type (ssp, ar, poam, all)")
	exportOSCALCmd.Flags().String("system-name", "", "system name for SSP")
	exportOSCALCmd.Flags().String("tenant", "default", "tenant slug")
	exportCmd.AddCommand(exportOSCALCmd)
}
