package cmd

import (
	"fmt"
	"os"
	"time"

	"github.com/saintzeroday/zds-core/report"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var reportPDFCmd = &cobra.Command{
	Use:   "pdf",
	Short: "Generate a PDF security assessment report",
	Run: func(cmd *cobra.Command, args []string) {
		output, _ := cmd.Flags().GetString("output")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		if output == "" {
			output = fmt.Sprintf("zds-report-%s.pdf", time.Now().Format("2006-01-02"))
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tenantID := resolveTenantID(db, tenantSlug)

		tenant, err := db.GetTenant(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting tenant: %v\n", err)
			os.Exit(1)
		}

		fmt.Println("[*] Gathering report data...")

		sevCounts, err := db.CountFindingsBySeverity(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error counting findings: %v\n", err)
			os.Exit(1)
		}

		intCount, extCount, err := db.CountAssetsByContext(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error counting assets: %v\n", err)
			os.Exit(1)
		}

		topAssets, err := db.TopAssetsByFindings(tenantID, 15)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting top assets: %v\n", err)
			os.Exit(1)
		}

		findings, err := db.ListFindingsFiltered(tenantID, "", "", "", "open")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing findings: %v\n", err)
			os.Exit(1)
		}

		stats, err := db.GetComplianceStats(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting compliance stats: %v\n", err)
			os.Exit(1)
		}

		breaches, err := db.ListSLABreaches(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting sla breaches: %v\n", err)
			os.Exit(1)
		}

		data := &report.ReportData{
			TenantName:      tenant.Name,
			GeneratedAt:     time.Now(),
			SeverityCounts:  sevCounts,
			InternalAssets:  intCount,
			ExternalAssets:  extCount,
			TopAssets:       topAssets,
			Findings:        findings,
			ComplianceStats: stats,
			SLABreaches:     len(breaches),
			RiskScore:       report.ComputeRiskScore(sevCounts, stats),
		}

		fmt.Printf("[*] Generating PDF report (%d findings, %d assets)...\n",
			sevCounts.Total, intCount+extCount)

		if err := report.GeneratePDF(data, output); err != nil {
			fmt.Fprintf(os.Stderr, "error generating pdf: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("[+] Report saved to %s\n", output)
	},
}

func init() {
	reportPDFCmd.Flags().String("output", "", "output file path (default: zds-report-YYYY-MM-DD.pdf)")
	reportPDFCmd.Flags().String("tenant", "default", "tenant slug")
	reportCmd.AddCommand(reportPDFCmd)
}
