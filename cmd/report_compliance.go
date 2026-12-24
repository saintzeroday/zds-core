package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

// complianceCheck represents a single NIST 800-171 / CMMC L2 control assessment.
type complianceCheck struct {
	ControlID    string   `json:"control_id"`
	CMMCPractice string   `json:"cmmc_practice"`
	Title        string   `json:"title"`
	Status       string   `json:"status"` // "pass", "fail", "partial", "not_assessed"
	Details      string   `json:"details"`
	Gaps         []string `json:"gaps,omitempty"`
}

type complianceReport struct {
	GeneratedAt string                 `json:"generated_at"`
	Framework   string                 `json:"framework"`
	Stats       *store.ComplianceStats `json:"stats"`
	Controls    []complianceCheck      `json:"controls"`
	Summary     complianceSummary      `json:"summary"`
	SLABreaches int                    `json:"sla_breaches"`
}

type complianceSummary struct {
	Total   int `json:"total"`
	Pass    int `json:"pass"`
	Partial int `json:"partial"`
	Fail    int `json:"fail"`
	NA      int `json:"not_assessed"`
}

var reportComplianceCmd = &cobra.Command{
	Use:   "compliance",
	Short: "NIST 800-171 / CMMC Level 2 compliance gap analysis",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tenantID := resolveTenantID(db, tenantSlug)

		stats, err := db.GetComplianceStats(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting stats: %v\n", err)
			os.Exit(1)
		}

		breaches, err := db.ListSLABreaches(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting sla breaches: %v\n", err)
			os.Exit(1)
		}

		controls := assessControls(stats)
		summary := summarizeControls(controls)

		if asJSON {
			out := complianceReport{
				GeneratedAt: time.Now().Format(time.RFC3339),
				Framework:   "NIST SP 800-171 Rev 2 / CMMC Level 2",
				Stats:       stats,
				Controls:    controls,
				Summary:     summary,
				SLABreaches: len(breaches),
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(out)
			return
		}

		now := time.Now()
		fmt.Printf("Compliance Report — NIST 800-171 / CMMC L2 — %s\n", now.Format("2006-01-02"))
		fmt.Println(strings.Repeat("=", 80))
		fmt.Println()
		fmt.Println("Assessment based on observable data in ZDS Core.")
		fmt.Println("Controls not covered by automated scanning are marked N/A.")
		fmt.Println()

		for _, c := range controls {
			statusLabel := statusIcon(c.Status)
			fmt.Printf("%s  %s (%s) — %s\n", statusLabel, c.ControlID, c.CMMCPractice, c.Title)
			fmt.Printf("      %s\n", c.Details)
			for _, gap := range c.Gaps {
				fmt.Printf("      - GAP: %s\n", gap)
			}
			fmt.Println()
		}

		fmt.Println(strings.Repeat("-", 80))
		fmt.Printf("Summary: %d pass, %d partial, %d fail, %d not assessed (of %d controls)\n",
			summary.Pass, summary.Partial, summary.Fail, summary.NA, summary.Total)

		if len(breaches) > 0 {
			fmt.Println()
			fmt.Printf("SLA BREACHES: %d findings overdue\n", len(breaches))
			fmt.Println()
			fmt.Printf("  %-8s %-8s %-35s %6s %6s %8s\n",
				"ID", "SEV", "TITLE", "OPEN", "SLA", "OVERDUE")
			fmt.Printf("  %-8s %-8s %-35s %6s %6s %8s\n",
				"--", "---", "-----", "----", "---", "-------")
			for _, b := range breaches {
				title := b.Title
				if len(title) > 35 {
					title = title[:32] + "..."
				}
				fmt.Printf("  %-8d %-8s %-35s %6d %6d %8d\n",
					b.FindingID, b.Severity, title, b.DaysOpen, b.SLADays, b.OverdueBy)
			}
		}

		fmt.Println()
		fmt.Println("Note: This assessment covers controls observable through automated scanning.")
		fmt.Println("A full CMMC assessment requires additional procedural and policy reviews.")
	},
}

func assessControls(s *store.ComplianceStats) []complianceCheck {
	var checks []complianceCheck

	// 3.4.1 — Baseline Configuration / System Inventory
	c341 := complianceCheck{
		ControlID:    "3.4.1",
		CMMCPractice: "CM.L2-3.4.1",
		Title:        "Baseline Configuration",
	}
	if s.TotalAssets > 0 && s.TotalSoftware > 0 {
		c341.Status = "pass"
		c341.Details = fmt.Sprintf("%d assets and %d software records tracked", s.TotalAssets, s.TotalSoftware)
	} else if s.TotalAssets > 0 {
		c341.Status = "partial"
		c341.Details = fmt.Sprintf("%d assets tracked, software inventory incomplete", s.TotalAssets)
		c341.Gaps = append(c341.Gaps, "Run enrichment to populate software inventory")
	} else {
		c341.Status = "fail"
		c341.Details = "No assets in inventory"
		c341.Gaps = append(c341.Gaps, "Run discovery scans to build asset inventory")
	}
	checks = append(checks, c341)

	// 3.4.9 — User-Installed Software Control
	c349 := complianceCheck{
		ControlID:    "3.4.9",
		CMMCPractice: "CM.L2-3.4.9",
		Title:        "User-Installed Software",
	}
	if s.TotalSoftware == 0 {
		c349.Status = "not_assessed"
		c349.Details = "No software inventory data available"
		c349.Gaps = append(c349.Gaps, "Run enrichment to build software inventory")
	} else if s.EOLSoftware == 0 {
		c349.Status = "pass"
		c349.Details = fmt.Sprintf("%d software tracked, none end-of-life", s.TotalSoftware)
	} else {
		c349.Status = "fail"
		c349.Details = fmt.Sprintf("%d of %d software installations are end-of-life", s.EOLSoftware, s.TotalSoftware)
		c349.Gaps = append(c349.Gaps, fmt.Sprintf("Remediate %d EOL software installations", s.EOLSoftware))
	}
	checks = append(checks, c349)

	// 3.11.2 — Vulnerability Scanning
	c3112 := complianceCheck{
		ControlID:    "3.11.2",
		CMMCPractice: "RA.L2-3.11.2",
		Title:        "Vulnerability Scanning",
	}
	if s.TotalAssets == 0 {
		c3112.Status = "fail"
		c3112.Details = "No assets scanned"
		c3112.Gaps = append(c3112.Gaps, "Run discovery and port scans")
	} else if s.AssetsWithFindings >= s.TotalAssets {
		c3112.Status = "pass"
		c3112.Details = fmt.Sprintf("All %d assets have scan data", s.TotalAssets)
	} else {
		unscanned := s.TotalAssets - s.AssetsWithFindings
		c3112.Status = "partial"
		c3112.Details = fmt.Sprintf("%d of %d assets have scan data", s.AssetsWithFindings, s.TotalAssets)
		c3112.Gaps = append(c3112.Gaps, fmt.Sprintf("%d assets have no scan results", unscanned))
	}
	checks = append(checks, c3112)

	// 3.11.3 — Vulnerability Remediation
	c3113 := complianceCheck{
		ControlID:    "3.11.3",
		CMMCPractice: "RA.L2-3.11.3",
		Title:        "Vulnerability Remediation",
	}
	critHigh := s.OpenCritical + s.OpenHigh
	if critHigh == 0 {
		c3113.Status = "pass"
		c3113.Details = "No open critical or high findings"
	} else {
		c3113.Status = "fail"
		c3113.Details = fmt.Sprintf("%d critical + %d high findings open", s.OpenCritical, s.OpenHigh)
		if s.OpenCritical > 0 {
			c3113.Gaps = append(c3113.Gaps, fmt.Sprintf("Remediate %d critical findings", s.OpenCritical))
		}
		if s.OpenHigh > 0 {
			c3113.Gaps = append(c3113.Gaps, fmt.Sprintf("Remediate %d high findings", s.OpenHigh))
		}
	}
	checks = append(checks, c3113)

	// 3.13.1 — Boundary Protection
	c3131 := complianceCheck{
		ControlID:    "3.13.1",
		CMMCPractice: "SC.L2-3.13.1",
		Title:        "Boundary Protection",
	}
	if s.ExternalAssets == 0 {
		c3131.Status = "not_assessed"
		c3131.Details = "No external assets tracked"
		c3131.Gaps = append(c3131.Gaps, "Run external discovery to identify boundary assets")
	} else if s.ExternalCriticalHigh == 0 {
		c3131.Status = "pass"
		c3131.Details = fmt.Sprintf("%d external assets monitored, no critical/high findings", s.ExternalAssets)
	} else {
		c3131.Status = "fail"
		c3131.Details = fmt.Sprintf("%d critical/high findings on external/internet-facing assets", s.ExternalCriticalHigh)
		c3131.Gaps = append(c3131.Gaps, fmt.Sprintf("Remediate %d external critical/high findings", s.ExternalCriticalHigh))
	}
	checks = append(checks, c3131)

	// 3.14.1 — Flaw Remediation
	c3141 := complianceCheck{
		ControlID:    "3.14.1",
		CMMCPractice: "SI.L2-3.14.1",
		Title:        "Flaw Remediation",
	}
	if s.KEVOpenFindings == 0 && s.OpenCritical == 0 {
		c3141.Status = "pass"
		c3141.Details = "No KEV or critical findings open"
	} else {
		c3141.Status = "fail"
		c3141.Details = fmt.Sprintf("%d KEV findings open, %d critical findings open", s.KEVOpenFindings, s.OpenCritical)
		if s.KEVOpenFindings > 0 {
			c3141.Gaps = append(c3141.Gaps, fmt.Sprintf("Remediate %d CISA KEV findings (mandatory)", s.KEVOpenFindings))
		}
		if s.OpenCritical > 0 {
			c3141.Gaps = append(c3141.Gaps, fmt.Sprintf("Remediate %d critical findings", s.OpenCritical))
		}
	}
	checks = append(checks, c3141)

	// 3.14.2 — Malicious Code Protection / Software Updates
	c3142 := complianceCheck{
		ControlID:    "3.14.2",
		CMMCPractice: "SI.L2-3.14.2",
		Title:        "Malicious Code Protection",
	}
	if s.TotalSoftware == 0 {
		c3142.Status = "not_assessed"
		c3142.Details = "No software inventory to assess"
	} else if s.EOLSoftware == 0 {
		c3142.Status = "pass"
		c3142.Details = "No end-of-life software detected"
	} else {
		c3142.Status = "fail"
		c3142.Details = fmt.Sprintf("%d EOL software installations lack security updates", s.EOLSoftware)
		c3142.Gaps = append(c3142.Gaps, "Upgrade or remove end-of-life software")
	}
	checks = append(checks, c3142)

	// 3.14.3 — Security Alerts, Advisories, and Directives
	c3143 := complianceCheck{
		ControlID:    "3.14.3",
		CMMCPractice: "SI.L2-3.14.3",
		Title:        "Security Alerts and Advisories",
	}
	if s.UnassignedCritHigh == 0 {
		if critHigh > 0 {
			c3143.Details = "All critical/high findings are assigned"
		} else {
			c3143.Details = "No critical/high findings to track"
		}
		c3143.Status = "pass"
	} else {
		if s.UnassignedCritHigh == critHigh {
			c3143.Status = "fail"
		} else {
			c3143.Status = "partial"
		}
		c3143.Details = fmt.Sprintf("%d of %d critical/high findings unassigned", s.UnassignedCritHigh, critHigh)
		c3143.Gaps = append(c3143.Gaps, fmt.Sprintf("Assign %d untracked critical/high findings to owners", s.UnassignedCritHigh))
	}
	checks = append(checks, c3143)

	return checks
}

func summarizeControls(checks []complianceCheck) complianceSummary {
	var s complianceSummary
	s.Total = len(checks)
	for _, c := range checks {
		switch c.Status {
		case "pass":
			s.Pass++
		case "partial":
			s.Partial++
		case "fail":
			s.Fail++
		case "not_assessed":
			s.NA++
		}
	}
	return s
}

func statusIcon(status string) string {
	switch status {
	case "pass":
		return "PASS"
	case "partial":
		return "PART"
	case "fail":
		return "FAIL"
	default:
		return "N/A "
	}
}

func init() {
	reportComplianceCmd.Flags().Bool("json", false, "output as JSON")
	reportComplianceCmd.Flags().String("tenant", "default", "tenant slug")
	reportCmd.AddCommand(reportComplianceCmd)
}
