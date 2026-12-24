package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/scanner/cloud"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var cloudScanM365Cmd = &cobra.Command{
	Use:   "scan-m365",
	Short: "Run M365 security assessment against a Microsoft 365 tenant",
	RunE:  runCloudScanM365,
}

func init() {
	cloudCmd.AddCommand(cloudScanM365Cmd)
	cloudScanM365Cmd.Flags().String("azure-tenant-id", "", "Azure AD tenant ID")
	cloudScanM365Cmd.Flags().String("client-id", "", "Azure AD application client ID")
	cloudScanM365Cmd.Flags().String("client-secret", "", "Azure AD application client secret")
	cloudScanM365Cmd.Flags().Bool("json", false, "output results as JSON")
	cloudScanM365Cmd.Flags().String("tenant", "default", "tenant slug")
	cloudScanM365Cmd.Flags().String("evidence", "", "offline M365 evidence export JSON (exclusive with Graph credentials)")
}

func runCloudScanM365(cmd *cobra.Command, _ []string) error {
	azureTenantID, _ := cmd.Flags().GetString("azure-tenant-id")
	clientID, _ := cmd.Flags().GetString("client-id")
	clientSecret, _ := cmd.Flags().GetString("client-secret")
	asJSON, _ := cmd.Flags().GetBool("json")
	tenantSlug, _ := cmd.Flags().GetString("tenant")

	evidencePath, _ := cmd.Flags().GetString("evidence")
	var config *cloud.M365Config
	var err error
	if evidencePath != "" {
		if azureTenantID != "" || clientID != "" || clientSecret != "" {
			return fmt.Errorf("evidence import cannot be combined with Graph credentials")
		}
		file, openErr := os.Open(evidencePath)
		if openErr != nil {
			return fmt.Errorf("opening m365 evidence: %w", openErr)
		}
		if info, statErr := file.Stat(); statErr != nil || !info.Mode().IsRegular() {
			file.Close()
			return fmt.Errorf("m365 evidence must be a regular file")
		}
		config, err = cloud.ImportM365Evidence(file)
		file.Close()
		if err != nil {
			return fmt.Errorf("importing m365 evidence: %w", err)
		}
		azureTenantID = config.TenantID
	} else {
		if azureTenantID == "" || clientID == "" || clientSecret == "" {
			return fmt.Errorf("provide --evidence or all three Graph credentials")
		}
		fmt.Fprintln(cmd.ErrOrStderr(), "[*] authenticating to Microsoft Graph API...")
		client := cloud.NewGraphClient(azureTenantID, clientID, clientSecret)
		if err := client.AuthenticateContext(cmd.Context()); err != nil {
			return fmt.Errorf("authentication failed: %w", err)
		}
		config, err = cloud.CollectM365ConfigContext(cmd.Context(), client)
		if err != nil {
			return fmt.Errorf("data collection failed: %w", err)
		}
	}
	if err := cmd.Context().Err(); err != nil {
		return err
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "[*] collected: %d users, %d CA policies, %d mail flow rules\n", len(config.Users), len(config.ConditionalAccessPolicies), len(config.MailFlowRules))

	// Run checks
	fmt.Fprintf(cmd.ErrOrStderr(), "[*] running %d security checks...\n", len(cloud.AllM365Checks()))
	result := cloud.RunM365Scan(config)

	// Store results
	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()

	tenantID, err := db.TenantIDBySlug(tenantSlug)
	if err != nil {
		return fmt.Errorf("tenant %q not found: %w", tenantSlug, err)
	}

	resultsJSON, err := json.Marshal(result.Results)
	if err != nil {
		return fmt.Errorf("marshaling results: %w", err)
	}

	modelResult := &model.M365ScanResult{
		TenantID:            tenantID,
		EvidenceCollectedAt: config.EvidenceCollectedAt,
		EvidenceSource:      "graph",
		AzureTenantID:       azureTenantID,
		OverallScore:        result.OverallScore,
		CategoryScores:      result.CategoryScores,
		TotalChecks:         result.TotalChecks,
		PassedChecks:        result.PassedChecks,
		FailedChecks:        result.FailedChecks,
		NotAssessedChecks:   result.NotAssessedChecks,
		ResultsJSON:         string(resultsJSON),
		ScannedAt:           time.Now(),
	}

	if evidencePath != "" {
		modelResult.EvidenceSource = "offline_export"
	}
	id, err := db.InsertM365ScanResult(modelResult)
	if err != nil {
		return fmt.Errorf("storing m365 results: %w", err)
	} else {
		fmt.Fprintf(cmd.ErrOrStderr(), "[*] results stored (id=%d)\n", id)
	}

	modelResult.ID = id
	// Output
	if asJSON {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(modelResult)
	}

	printM365Results(result)
	return nil
}

func printM365Results(result *cloud.M365ScanResult) {
	fmt.Println()
	fmt.Println("=== ZDS M365 Security Assessment ===")
	fmt.Printf("Score: %s\n", cloud.FormatScore(result.OverallScore))
	fmt.Printf("Total: %d  |  Passed: %d  |  Failed: %d  |  Not assessed: %d\n\n",
		result.TotalChecks, result.PassedChecks, result.FailedChecks, result.NotAssessedChecks)

	fmt.Println("Category Scores:")
	for cat, score := range result.CategoryScores {
		if score < 0 {
			fmt.Printf("  %-25s not assessed (incomplete evidence)\n", cat)
		} else {
			fmt.Printf("  %-25s %3d%%\n", cat, score)
		}
	}
	fmt.Println()

	for _, r := range result.Results {
		if r.Status == "not_assessed" {
			fmt.Printf("[NOT ASSESSED] %s: %s\n", r.CheckID, r.Evidence)
		}
	}
	// Failed checks
	for _, r := range result.Results {
		if r.Status != "fail" {
			continue
		}
		fmt.Printf("[%s] %s [%s] %s\n", severityTag(r.Severity), r.CheckID, r.Category, r.Title)
		fmt.Printf("  Evidence: %s\n", r.Evidence)
		if r.Remediation != "" {
			fmt.Printf("  Fix: %s\n", r.Remediation)
		}
		if r.MITREAttackTID != "" {
			fmt.Printf("  MITRE: %s\n", r.MITREAttackTID)
		}
		if r.Details != "" {
			fmt.Printf("  Details: %s\n", r.Details)
		}
		fmt.Println()
	}

	// Passed checks summary
	passed := 0
	for _, r := range result.Results {
		if r.Status == "pass" {
			passed++
		}
	}
	if passed > 0 {
		fmt.Printf("%d check(s) passed\n", passed)
	}
}
