package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/scuba"
	"github.com/spf13/cobra"
)

var scubaCmd = &cobra.Command{
	Use:   "scuba",
	Short: "CISA SCuBA (ScubaGear / ScubaGoggles) baseline assessment",
	Long: `Work with CISA's Secure Cloud Business Applications (SCuBA) baselines:

- list bundled M365 / Google Workspace policies
- ingest a ScubaGear or ScubaGoggles ScubaResults.json
- run ScubaGear (PowerShell) or ScubaGoggles (Python) when installed

Baselines bundled from cisagov/ScubaGear and cisagov/ScubaGoggles (CC0-1.0).
See scuba/ATTRIBUTION.md.`,
}

var scubaListCmd = &cobra.Command{
	Use:       "list [m365|gws|all]",
	Short:     "List bundled SCuBA baseline controls",
	Args:      cobra.ExactArgs(1),
	ValidArgs: []string{"m365", "gws", "all"},
	RunE:      runSCuBAList,
}

var scubaImportCmd = &cobra.Command{
	Use:   "import",
	Short: "Ingest a ScubaGear or ScubaGoggles ScubaResults.json",
	RunE:  runSCuBAImport,
}

var scubaRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Invoke ScubaGear (M365) or ScubaGoggles (GWS) and parse the result",
	RunE:  runSCuBARun,
}

var scubaCoverageCmd = &cobra.Command{
	Use:   "coverage",
	Short: "Show baseline coverage from an ingested or fresh report",
	RunE:  runSCuBACoverage,
}

func init() {
	rootCmd.AddCommand(scubaCmd)
	scubaCmd.AddCommand(scubaListCmd)
	scubaCmd.AddCommand(scubaImportCmd)
	scubaCmd.AddCommand(scubaRunCmd)
	scubaCmd.AddCommand(scubaCoverageCmd)

	scubaListCmd.Flags().Bool("json", false, "emit as JSON")
	scubaListCmd.Flags().String("product", "", "filter by product (e.g. 'Entra ID', 'Gmail')")

	scubaImportCmd.Flags().String("file", "", "path to ScubaResults.json (required)")
	scubaImportCmd.Flags().String("tenant", "", "tenant / organization label override")
	scubaImportCmd.Flags().Bool("json", false, "emit parsed report as JSON")
	_ = scubaImportCmd.MarkFlagRequired("file")

	scubaRunCmd.Flags().String("suite", "", "M365 or GWS (required)")
	scubaRunCmd.Flags().String("tenant", "", "tenant / organization name")
	scubaRunCmd.Flags().StringSlice("products", nil, "product list (default *)")
	scubaRunCmd.Flags().String("outdir", "", "directory to write ScubaResults.json (default temp dir)")
	scubaRunCmd.Flags().String("config", "", "path to a ScubaGear/Goggles config file")
	_ = scubaRunCmd.MarkFlagRequired("suite")

	scubaCoverageCmd.Flags().String("file", "", "path to an ingested ScubaResults.json")
	scubaCoverageCmd.Flags().String("suite", "", "M365 or GWS (defaults to suite from file)")
}

func runSCuBAList(cmd *cobra.Command, args []string) error {
	what := strings.ToLower(args[0])
	asJSON, _ := cmd.Flags().GetBool("json")
	product, _ := cmd.Flags().GetString("product")

	var controls []scuba.BaselineControl
	switch what {
	case "m365":
		controls = scuba.M365Baseline()
	case "gws":
		controls = scuba.GWSBaseline()
	case "all":
		controls = scuba.AllControls()
	default:
		return fmt.Errorf("unknown target %q (m365|gws|all)", what)
	}
	if product != "" {
		filtered := controls[:0]
		for _, c := range controls {
			if strings.EqualFold(c.Product, product) {
				filtered = append(filtered, c)
			}
		}
		controls = filtered
	}
	sort.Slice(controls, func(i, j int) bool { return controls[i].ID < controls[j].ID })

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(controls)
	}
	for _, c := range controls {
		crit := c.Criticality
		if crit == "" {
			crit = "-"
		}
		fmt.Printf("%-28s  [%-6s]  %-22s  %s\n", c.ID, crit, truncateProduct(c.Product, 22), c.Title)
	}
	fmt.Fprintf(os.Stderr, "\n%d controls — CISA SCuBA baselines (CC0-1.0)\n", len(controls))
	return nil
}

func runSCuBAImport(cmd *cobra.Command, _ []string) error {
	file, _ := cmd.Flags().GetString("file")
	tenant, _ := cmd.Flags().GetString("tenant")
	asJSON, _ := cmd.Flags().GetBool("json")

	f, err := os.Open(file)
	if err != nil {
		return fmt.Errorf("opening %s: %w", file, err)
	}
	defer f.Close()
	rep, err := scuba.ParseReportFile(f, file, tenant)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	printScubaSummary(rep)
	return nil
}

func runSCuBARun(cmd *cobra.Command, _ []string) error {
	suite, _ := cmd.Flags().GetString("suite")
	tenant, _ := cmd.Flags().GetString("tenant")
	products, _ := cmd.Flags().GetStringSlice("products")
	outdir, _ := cmd.Flags().GetString("outdir")
	cfg, _ := cmd.Flags().GetString("config")
	suite = strings.ToUpper(suite)
	if suite != scuba.SuiteM365 && suite != scuba.SuiteGWS {
		return fmt.Errorf("--suite must be M365 or GWS")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	rep, err := scuba.Run(ctx, scuba.RunnerOptions{
		Suite:      suite,
		OutDir:     outdir,
		Tenant:     tenant,
		Products:   products,
		ConfigFile: cfg,
	})
	if err != nil {
		return err
	}
	printScubaSummary(rep)
	return nil
}

func runSCuBACoverage(cmd *cobra.Command, _ []string) error {
	file, _ := cmd.Flags().GetString("file")
	suite, _ := cmd.Flags().GetString("suite")
	suite = strings.ToUpper(suite)

	var rep *scuba.Report
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		rep, err = scuba.ParseReportFile(f, file, "")
		if err != nil {
			return err
		}
		if suite == "" {
			suite = rep.Suite
		}
	}
	if suite == "" {
		return fmt.Errorf("provide --file or --suite")
	}
	stats := scuba.Coverage(suite, rep)
	fmt.Printf("Suite:           %s\n", stats.Suite)
	fmt.Printf("Total baseline:  %d\n", stats.TotalBaseline)
	fmt.Printf("Assessed:        %d\n", stats.Assessed)
	fmt.Printf("Passing:         %d\n", stats.Passing)
	fmt.Printf("Failing:         %d\n", stats.Failing)
	fmt.Printf("Coverage:        %.1f%%\n", stats.CoveragePct)
	fmt.Printf("Pass rate:       %.1f%%\n", stats.PassPct)
	return nil
}

func printScubaSummary(rep *scuba.Report) {
	fmt.Printf("Tool:        %s %s\nSuite:       %s\nTenant:      %s\nGenerated:   %s\n",
		rep.Tool, rep.ToolVersion, rep.Suite, rep.Tenant, rep.GeneratedAt.Format(time.RFC3339))
	s := rep.Summary
	fmt.Printf("Total:       %d\n  pass:    %d\n  fail:    %d\n  warning: %d\n  error:   %d\n  manual:  %d\n  n/a:     %d\n",
		s.Total, s.Pass, s.Fail, s.Warning, s.Error, s.Manual, s.NA)
	if s.Fail > 0 {
		fmt.Println("\nFailing controls:")
		for _, r := range rep.Results {
			if r.Status == scuba.StatusFail {
				bc := scuba.ControlByID(r.ID)
				title := r.ID
				if bc != nil {
					title = bc.ID + " — " + bc.Title
				}
				fmt.Printf("  [FAIL] %s\n", title)
				if r.Detail != "" {
					fmt.Printf("         %s\n", truncateProduct(strings.ReplaceAll(r.Detail, "\n", " "), 200))
				}
			}
		}
	}
}

func truncateProduct(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
