package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/scanner"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var adScanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Run AD security assessment against a domain controller",
	RunE:  runADScan,
}

func init() {
	adCmd.AddCommand(adScanCmd)
	adScanCmd.Flags().String("server", "", "domain controller hostname or IP")
	adScanCmd.Flags().String("user", "", "LDAP bind user (DOMAIN\\user or user@domain)")
	adScanCmd.Flags().String("password", "", "LDAP bind password (prefer --password-env)")
	adScanCmd.Flags().String("password-env", "", "environment variable containing the LDAP bind password")
	adScanCmd.Flags().String("base-dn", "", "base DN (e.g. DC=corp,DC=local)")
	adScanCmd.Flags().Bool("insecure", false, "use LDAP (389) instead of LDAPS (636)")
	adScanCmd.Flags().Bool("json", false, "output results as JSON")
	adScanCmd.Flags().String("tenant", "default", "tenant slug")
	_ = adScanCmd.MarkFlagRequired("server")
	_ = adScanCmd.MarkFlagRequired("user")
	_ = adScanCmd.MarkFlagRequired("base-dn")
}

func runADScan(cmd *cobra.Command, _ []string) error {
	server, _ := cmd.Flags().GetString("server")
	user, _ := cmd.Flags().GetString("user")
	password, err := resolveCommandPassword(cmd, true)
	if err != nil {
		return err
	}
	baseDN, _ := cmd.Flags().GetString("base-dn")
	insecure, _ := cmd.Flags().GetBool("insecure")
	asJSON, _ := cmd.Flags().GetBool("json")
	tenantSlug, _ := cmd.Flags().GetString("tenant")

	// Resolve persistence and tenant scope before any connection attempt. A missing
	// tenant is an error, never a nil object or an implicit default.
	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()
	tenantID, err := db.TenantIDBySlug(tenantSlug)
	if err != nil {
		return fmt.Errorf("resolving AD tenant: %w", err)
	}

	// Connect to LDAP
	fmt.Fprintf(os.Stderr, "[*] connecting to %s...\n", server)
	conn, err := scanner.DialLDAP(server, insecure)
	if err != nil {
		return fmt.Errorf("ldap connection failed: %w", err)
	}
	defer conn.Close()

	fmt.Fprintf(os.Stderr, "[*] binding as %s...\n", user)
	if err := scanner.BindLDAP(conn, user, password); err != nil {
		return fmt.Errorf("ldap bind failed")
	}

	// Collect data
	fmt.Fprintf(os.Stderr, "[*] collecting AD data from %s...\n", baseDN)
	data, err := scanner.CollectADData(conn, baseDN)
	if err != nil {
		return fmt.Errorf("data collection failed: %w", err)
	}
	fmt.Fprintf(os.Stderr, "[*] collected: %d users, %d computers, %d groups, %d GPOs\n",
		len(data.Users), len(data.Computers), len(data.Groups), len(data.GPOs))

	// Run checks
	fmt.Fprintf(os.Stderr, "[*] running %d security checks...\n", len(scanner.AllChecks()))
	result, err := scanner.RunADScan(data)
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	modelResult, err := storeADScanResults(db, tenantID, server, baseDN, result)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(modelResult)
	}
	printADResults(result)
	return nil
}

func storeADScanResults(db *store.DB, tenantID int64, server, baseDN string, result *scanner.ADScanResult) (*model.ADScanResult, error) {
	modelResult := &model.ADScanResult{
		TenantID:          tenantID,
		ServerAddress:     server,
		BaseDN:            baseDN,
		OverallScore:      result.OverallScore,
		CategoryScores:    result.CategoryScores,
		TotalChecks:       result.TotalChecks,
		PassedChecks:      result.PassedChecks,
		FailedChecks:      result.FailedChecks,
		NotAssessedChecks: result.NotAssessedChecks,
		ScannedAt:         time.Now(),
	}
	for _, r := range result.Results {
		modelResult.Results = append(modelResult.Results, model.ADCheckResultRow{
			CheckID:     r.CheckID,
			Category:    r.Category,
			Title:       r.Title,
			Severity:    r.Severity,
			Status:      r.Status,
			Evidence:    r.Evidence,
			Remediation: r.Remediation,
			MITREIDs:    r.MITREIDs,
			Details:     r.Details,
		})
	}

	id, err := db.InsertADScanResult(modelResult)
	if err != nil {
		return nil, fmt.Errorf("storing AD results: %w", err)
	} else {
		fmt.Fprintf(os.Stderr, "[*] results stored (id=%d)\n", id)
	}

	modelResult.ID = id

	// Also surface failed checks in the unified findings table. The
	// ad_scan_results table alone is invisible to `report summary` and the
	// findings API, so the most valuable findings (LAPS, LDAP signing, etc.)
	// never reach the operator's main view. Attach them to the DC's asset.
	adAssetID, err := getOrCreateADAsset(db, server, tenantID)
	if err != nil {
		return nil, err
	}
	if adAssetID > 0 {
		stored := 0
		for _, r := range result.Results {
			if r.Status != "fail" {
				continue
			}
			evidence := r.Evidence
			if len(r.MITREIDs) > 0 {
				evidence = strings.TrimSpace(evidence + "  [MITRE: " + strings.Join(r.MITREIDs, ", ") + "]")
			}
			if r.Remediation != "" {
				evidence = strings.TrimSpace(evidence + "  Fix: " + r.Remediation)
			}
			f := &model.Finding{
				TenantID:        tenantID,
				AssetID:         adAssetID,
				Scanner:         "ad",
				Category:        "ad_security",
				Title:           r.Title,
				Severity:        strings.ToLower(r.Severity),
				Evidence:        evidence,
				FingerprintHash: model.Fingerprint("ad", adAssetID, r.CheckID, ""),
				DiscoveredAt:    time.Now(),
			}
			if _, _, err := db.UpsertFinding(f); err != nil {
				return nil, fmt.Errorf("storing AD finding: %w", err)
			} else {
				stored++
			}
		}
		fmt.Fprintf(os.Stderr, "[*] %d AD finding(s) added to unified findings\n", stored)
	}

	return modelResult, nil
}

// getOrCreateADAsset resolves the domain controller's asset (reusing the one
// nmap discovery created when possible) so AD findings have a parent to link to.
func getOrCreateADAsset(db *store.DB, server string, tenantID int64) (int64, error) {
	a, err := db.GetAssetByIP("internal", server, tenantID)
	if err != nil {
		return 0, fmt.Errorf("looking up AD asset: %w", err)
	}
	if a != nil {
		return a.ID, nil
	}
	now := time.Now()
	id, err := db.InsertAsset(&model.Asset{
		TenantID:  tenantID,
		Context:   "internal",
		IPAddress: server,
		Hostname:  server,
		AssetType: "domain_controller",
		FirstSeen: now,
		LastSeen:  now,
	})
	if err != nil {
		return 0, fmt.Errorf("creating AD asset: %w", err)
	}
	return id, nil
}

func printADResults(result *scanner.ADScanResult) {
	fmt.Println()
	fmt.Println("=== SaintKnight AD Security Assessment ===")
	if result.OverallScore < 0 {
		fmt.Println("Score: incomplete assessment")
	} else {
		fmt.Printf("Score: %d/100\n", result.OverallScore)
	}
	fmt.Printf("Total: %d  |  Passed: %d  |  Failed: %d  |  Not assessed: %d\n\n",
		result.TotalChecks, result.PassedChecks, result.FailedChecks, result.NotAssessedChecks)

	// Category scores
	fmt.Println("Category Scores:")
	for cat, score := range result.CategoryScores {
		if score < 0 {
			fmt.Printf("  %-25s incomplete\n", cat)
		} else {
			fmt.Printf("  %-25s %3d%%\n", cat, score)
		}
	}
	fmt.Println()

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
		if len(r.MITREIDs) > 0 {
			fmt.Printf("  MITRE: %s\n", strings.Join(r.MITREIDs, ", "))
		}
		if len(r.Details) > 0 {
			max := 5
			if len(r.Details) < max {
				max = len(r.Details)
			}
			for _, d := range r.Details[:max] {
				fmt.Printf("    - %s\n", d)
			}
			if len(r.Details) > 5 {
				fmt.Printf("    ... and %d more\n", len(r.Details)-5)
			}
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

func severityTag(sev string) string {
	switch sev {
	case "critical":
		return "CRIT"
	case "high":
		return "HIGH"
	case "medium":
		return "MED "
	case "low":
		return "LOW "
	default:
		return "INFO"
	}
}
