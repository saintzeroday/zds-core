package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/export"
	"github.com/saintzeroday/zds-core/shadowbuilder"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var shadowAuditCmd = &cobra.Command{
	Use:   "shadow-audit",
	Short: "Run a Shadow Builder external audit and produce a client-ready report",
	Long: "Discovers employee-built apps published to the web for the authorized\n" +
		"domains/brands, scores them, and writes a branded client-ready report\n" +
		"(HTML + Markdown). This is the no-access 'free audit' deliverable — it only\n" +
		"reads what the perimeter already serves; it never authenticates or touches data.",
	RunE: func(cmd *cobra.Command, args []string) error {
		domainsCSV, _ := cmd.Flags().GetString("domains")
		brandsCSV, _ := cmd.Flags().GetString("brands")
		excludeCSV, _ := cmd.Flags().GetString("exclude")
		org, _ := cmd.Flags().GetString("org")
		outDir, _ := cmd.Flags().GetString("out-dir")
		tenantID, _ := cmd.Flags().GetInt64("tenant")
		if tenantID == 0 {
			tenantID = 1
		}

		scope := shadowbuilder.Scope{
			Enabled:           true,
			AuthorizedDomains: splitCSV(domainsCSV),
			BrandTerms:        splitCSV(brandsCSV),
			DoNotScan:         splitCSV(excludeCSV),
		}
		if err := scope.Authorize(); err != nil {
			return err
		}
		if org == "" {
			if len(scope.AuthorizedDomains) > 0 {
				org = scope.AuthorizedDomains[0]
			} else {
				org = "Client"
			}
		}
		if outDir == "" {
			outDir = "."
		}
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			return fmt.Errorf("creating output dir: %w", err)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("opening database: %w", err)
		}
		defer db.Close()

		weights, err := db.GetShadowBuilderRiskWeights(tenantID)
		if err != nil {
			return err
		}

		fmt.Fprintf(os.Stderr, "[*] scanning perimeter for %s (domains: %s, brands: %s)...\n",
			org, strings.Join(scope.AuthorizedDomains, ", "), strings.Join(scope.BrandTerms, ", "))

		scanner := shadowbuilder.NewExternalScanner(
			shadowbuilder.WithCTLookup(auditCTLookup),
			shadowbuilder.WithExternalTenant(tenantID),
		)
		apps, err := scanner.Discover(context.Background(), scope, weights)
		if err != nil {
			return fmt.Errorf("external scan: %w", err)
		}
		for _, a := range apps {
			a.TenantID = tenantID
			if _, _, err := db.UpsertShadowApp(a); err != nil {
				fmt.Fprintf(os.Stderr, "[!] store app %s: %v\n", a.URL, err)
			}
		}

		view, rollups, err := db.GetShadowBuilderView(tenantID)
		if err != nil {
			return fmt.Errorf("building view: %w", err)
		}
		sanctioned, _ := db.ListSanctionedPaths(tenantID)

		cov := export.ShadowBuilderCoverage{ExternalScanned: true, IntakeOpen: false}
		report := export.GenerateShadowBuilderReport(org, time.Now(), view, rollups, sanctioned, cov)

		htmlPath := filepath.Join(outDir, "shadow-builder-audit.html")
		mdPath := filepath.Join(outDir, "shadow-builder-audit.md")
		if err := os.WriteFile(htmlPath, []byte(report.RenderHTML()), 0o644); err != nil {
			return fmt.Errorf("writing html: %w", err)
		}
		if err := os.WriteFile(mdPath, []byte(report.RenderMarkdown()), 0o644); err != nil {
			return fmt.Errorf("writing markdown: %w", err)
		}

		fmt.Printf("\n[+] Shadow Builder audit for %s\n", org)
		fmt.Printf("    apps found:        %d (critical %d, high %d)\n", rollups.Total, rollups.Critical, rollups.High)
		fmt.Printf("    public/reachable:  %d\n", rollups.PublicReachable)
		fmt.Printf("    holding prod creds:%d\n", rollups.ProdCredentialed)
		fmt.Printf("    report (HTML):     %s\n", htmlPath)
		fmt.Printf("    report (Markdown): %s\n", mdPath)
		return nil
	},
}

// auditCTLookup adapts easm's certificate-transparency query to the
// shadowbuilder.CTLookup signature.
func auditCTLookup(ctx context.Context, domain string) ([]string, error) {
	eng := easm.NewDiscoveryEngine(nil)
	subs, err := eng.CheckCertTransparency(ctx, domain)
	if err != nil {
		return nil, err
	}
	hosts := make([]string, 0, len(subs))
	for _, s := range subs {
		hosts = append(hosts, s.Subdomain)
	}
	return hosts, nil
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func init() {
	shadowAuditCmd.Flags().String("domains", "", "comma-separated authorized domains (e.g. acme.com,acme.io)")
	shadowAuditCmd.Flags().String("brands", "", "comma-separated brand/company terms to seed platform discovery")
	shadowAuditCmd.Flags().String("exclude", "", "comma-separated hosts to never scan (do-not-scan list)")
	shadowAuditCmd.Flags().String("org", "", "organization name for the report (defaults to first domain)")
	shadowAuditCmd.Flags().String("out-dir", ".", "directory for the report files")
	shadowAuditCmd.Flags().Int64("tenant", 1, "tenant ID")
	rootCmd.AddCommand(shadowAuditCmd)
}
