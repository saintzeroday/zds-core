package cmd

import (
	"fmt"
	"os"
	"sort"

	"github.com/saintzeroday/zds-core/compliance"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var complianceCmd = &cobra.Command{
	Use:   "compliance",
	Short: "Framework compliance — assess against a selected methodology (NIST, HIPAA, CIS, STIG, …)",
}

var complianceFrameworksCmd = &cobra.Command{
	Use:   "frameworks",
	Short: "List the selectable compliance frameworks/methodologies",
	RunE: func(cmd *cobra.Command, _ []string) error {
		fmt.Printf("%-18s %-30s %s\n", "ID", "NAME", "STATUS")
		fmt.Println("------------------------------------------------------------------------")
		for _, f := range compliance.Frameworks {
			status := "ready"
			if f.Authority == "import-pending" {
				status = "import-pending (needs authoritative content)"
			}
			fmt.Printf("%-18s %-30s %s\n", f.ID, f.Name, status)
		}
		return nil
	},
}

var complianceReportCmd = &cobra.Command{
	Use:   "report",
	Short: "Assess the latest AD scan against a chosen framework and report mapped compliance",
	RunE: func(cmd *cobra.Command, _ []string) error {
		fwID, _ := cmd.Flags().GetString("framework")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		fw, ok := compliance.FrameworkByID(fwID)
		if !ok {
			return fmt.Errorf("unknown framework %q (run 'compliance frameworks' to list)", fwID)
		}
		if fw.Authority == "import-pending" {
			return fmt.Errorf("framework %q has no authoritative content imported yet; native checks are %s-aligned by topic but not yet scorable — import its content (roadmap Phase 3)", fw.ID, fw.Name)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("opening database: %w", err)
		}
		defer db.Close()

		tenant, err := db.GetTenantBySlug(tenantSlug)
		if err != nil {
			return fmt.Errorf("tenant %q not found: %w", tenantSlug, err)
		}

		results, err := db.ListADScanResults(tenant.ID)
		if err != nil {
			return fmt.Errorf("loading AD scan results: %w", err)
		}
		if len(results) == 0 {
			return fmt.Errorf("no AD scan results for tenant %q — run 'ad scan' first", tenantSlug)
		}
		// Most recent scan provides the check results.
		latest := results[0]
		for _, r := range results {
			if r.ScannedAt.After(latest.ScannedAt) {
				latest = r
			}
		}

		checkResults := make(map[string]string, len(latest.Results))
		for _, c := range latest.Results {
			checkResults[c.CheckID] = c.Status
		}

		rep := compliance.Report(fw, checkResults)
		fmt.Fprintf(os.Stderr, "[*] assessed against %d AD checks from scan at %s\n", len(checkResults), latest.ScannedAt.Format("2006-01-02 15:04"))
		printComplianceReport(rep)
		return nil
	},
}

func printComplianceReport(rep compliance.FrameworkReport) {
	fmt.Println()
	fmt.Println("============================================================")
	fmt.Printf("  COMPLIANCE: %s\n", rep.Framework.Name)
	fmt.Printf("  Methodology: %s  (%s)\n", rep.Framework.ID, rep.Framework.Authority)
	fmt.Println("============================================================")
	fmt.Printf("  Controls assessed: %d   Passed: %d   Failed: %d\n", rep.Assessed, rep.Passed, rep.Failed)
	fmt.Printf("  Compliance score:  %d%%\n\n", rep.Score)

	failed := make([]compliance.ControlResult, 0)
	for _, c := range rep.Controls {
		if c.Status == "fail" {
			failed = append(failed, c)
		}
	}
	if len(failed) > 0 {
		fmt.Println("  FAILED CONTROLS (gaps):")
		sort.Slice(failed, func(i, j int) bool { return failed[i].Control < failed[j].Control })
		for _, c := range failed {
			fmt.Printf("    [FAIL] %-12s  (checks: %v)\n", c.Control, c.Checks)
		}
		fmt.Println()
	}
	fmt.Println("  PASSED CONTROLS:")
	for _, c := range rep.Controls {
		if c.Status == "pass" {
			fmt.Printf("    [PASS] %s\n", c.Control)
		}
	}
}

func init() {
	complianceReportCmd.Flags().String("framework", "nist-800-53", "framework to assess against (see 'compliance frameworks')")
	complianceReportCmd.Flags().String("tenant", "default", "tenant slug")
	complianceCmd.AddCommand(complianceFrameworksCmd)
	complianceCmd.AddCommand(complianceReportCmd)
	rootCmd.AddCommand(complianceCmd)
}
