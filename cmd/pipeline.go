package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/scanner"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var pipelineCmd = &cobra.Command{
	Use:   "pipeline",
	Short: "Run full scan pipeline (discover → scan → enrich)",
	Long:  "Single-command pipeline that chains host discovery, port scanning, and optional Windows enrichment.",
	RunE: func(cmd *cobra.Command, args []string) error {
		return runPipelineCommand(cmd, args, pipelineCommandScanners{
			discover:        scanner.RunDiscovery,
			portscan:        scanner.RunPortScan,
			discoverContext: scanner.RunDiscoveryContext,
			portscanContext: scanner.RunPortScanContext,
			enrichContext:   scanner.RunEnrichmentContext,
		})
	},
}

type pipelineCommandScanners struct {
	discover        func(string, string, ...bool) (*model.ScanRun, []model.Asset, error)
	portscan        func(string, string, string, ...bool) (*model.ScanRun, []scanner.PortScanResult, error)
	discoverContext func(context.Context, string, string, ...bool) (*model.ScanRun, []model.Asset, error)
	portscanContext func(context.Context, string, string, string, ...bool) (*model.ScanRun, []scanner.PortScanResult, error)
	enrichContext   func(context.Context, string, string, string, bool) (*model.ScanRun, *scanner.SystemInfo, []scanner.InstalledProgram, error)
}

func runPipelineCommand(cmd *cobra.Command, args []string, runners pipelineCommandScanners) error {
	context, _ := cmd.Flags().GetString("context")
	target, _ := cmd.Flags().GetString("target")
	ports, _ := cmd.Flags().GetString("ports")
	user, _ := cmd.Flags().GetString("user")
	password, err := resolveCommandPassword(cmd, user != "")
	if err != nil {
		return err
	}
	if password != "" && user == "" {
		return fmt.Errorf("--user is required with password input")
	}

	if context != "internal" && context != "external" {
		return fmt.Errorf("--context is required (internal or external)")
	}
	if target == "" {
		return fmt.Errorf("--target is required")
	}

	noPing, _ := cmd.Flags().GetBool("no-ping")
	doEnrich := user != "" && password != ""
	steps := "2"
	if doEnrich {
		steps = "3"
	}

	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()

	// --- Step 1: Discovery ---
	fmt.Printf("[*] Step 1/%s: Host discovery against %s (%s)\n", steps, target, context)

	var sr *model.ScanRun
	var assets []model.Asset
	if runners.discoverContext != nil {
		sr, assets, err = runners.discoverContext(cmd.Context(), target, context, noPing)
	} else {
		sr, assets, err = runners.discover(target, context, noPing)
	}
	if err != nil {
		return fmt.Errorf("discovery failed: %w", err)
	}
	fmt.Printf("[+] Discovered %d hosts in %.1fs\n", len(assets), sr.EndTime.Sub(sr.StartTime).Seconds())

	if _, err := db.InsertScanRun(sr); err != nil {
		return fmt.Errorf("storing discovery scan: %w", err)
	}

	ips := make([]string, 0, len(assets))
	for _, asset := range assets {
		ips = append(ips, asset.IPAddress)
	}
	assetIDs, err := db.GetAssetIDsByIP(context, ips, 1)
	if err != nil {
		return fmt.Errorf("looking up discovered assets: %w", err)
	}
	var newAssets, updatedAssets int
	for _, a := range assets {
		if assetIDs[a.IPAddress] != 0 {
			if err := db.UpdateLastSeen(context, a.IPAddress, a.LastSeen); err != nil {
				return fmt.Errorf("updating discovered asset: %w", err)
			}
			updatedAssets++
		} else {
			a.TenantID = 1
			id, err := db.InsertAsset(&a)
			if err != nil {
				return fmt.Errorf("storing discovered asset: %w", err)
			}
			assetIDs[a.IPAddress] = id
			newAssets++
		}
	}
	fmt.Printf("[+] Assets: %d new, %d updated\n", newAssets, updatedAssets)

	if len(assets) == 0 {
		fmt.Println("[!] No hosts discovered. Pipeline complete.")
		return nil
	}

	// --- Step 2: Port Scan ---
	fmt.Printf("\n[*] Step 2/%s: Port scanning against %s\n", steps, target)
	if ports != "" {
		fmt.Printf("[*] Ports: %s\n", ports)
	}

	var sr2 *model.ScanRun
	var results []scanner.PortScanResult
	if runners.portscanContext != nil {
		sr2, results, err = runners.portscanContext(cmd.Context(), target, context, ports, noPing)
	} else {
		sr2, results, err = runners.portscan(target, context, ports, noPing)
	}
	if err != nil {
		return fmt.Errorf("port scan failed: %w", err)
	}

	totalFindings := 0
	for _, r := range results {
		totalFindings += len(r.Findings)
	}
	fmt.Printf("[+] Found %d services on %d hosts in %.1fs\n",
		totalFindings, len(results), sr2.EndTime.Sub(sr2.StartTime).Seconds())

	if _, err := db.InsertScanRun(sr2); err != nil {
		return fmt.Errorf("storing port scan: %w", err)
	}

	ips = ips[:0]
	for _, result := range results {
		if assetIDs[result.Asset.IPAddress] == 0 {
			ips = append(ips, result.Asset.IPAddress)
		}
	}
	newAssetIDs, err := db.GetAssetIDsByIP(context, ips, 1)
	if err != nil {
		return fmt.Errorf("looking up scanned assets: %w", err)
	}
	for ip, id := range newAssetIDs {
		assetIDs[ip] = id
	}
	var findingsInserted int
	for _, r := range results {
		assetID := assetIDs[r.Asset.IPAddress]
		if assetID != 0 {
			if err := db.UpdateLastSeen(context, r.Asset.IPAddress, r.Asset.LastSeen); err != nil {
				return fmt.Errorf("updating scanned asset: %w", err)
			}
		} else {
			a := r.Asset
			a.TenantID = 1
			id, err := db.InsertAsset(&a)
			if err != nil {
				return fmt.Errorf("storing scanned asset: %w", err)
			}
			assetID = id
			assetIDs[r.Asset.IPAddress] = id
		}

		for _, f := range r.Findings {
			f.AssetID = assetID
			location := fmt.Sprintf("%s:%d/%s", r.Asset.IPAddress, f.Port, f.Protocol)
			f.FingerprintHash = model.Fingerprint(f.Scanner, assetID, location, f.Title)
			if _, _, err := db.UpsertFinding(&f); err != nil {
				return fmt.Errorf("storing port finding: %w", err)
			}
			findingsInserted++
		}
	}
	fmt.Printf("[+] Stored %d findings\n", findingsInserted)

	// --- Step 3: Enrichment (optional) ---
	if doEnrich {
		insecure, _ := cmd.Flags().GetBool("insecure")
		fmt.Printf("\n[*] Step 3/%s: Windows enrichment via WinRM\n", steps)

		var enriched, enrichFailed int
		for _, a := range assets {
			existingID := assetIDs[a.IPAddress]
			if existingID == 0 {
				return fmt.Errorf("enrichment asset is missing")
			}

			fmt.Printf("[*] Enriching %s...\n", a.IPAddress)

			var sr3 *model.ScanRun
			var sysInfo *scanner.SystemInfo
			var programs []scanner.InstalledProgram
			if runners.enrichContext != nil {
				sr3, sysInfo, programs, err = runners.enrichContext(cmd.Context(), a.IPAddress, user, password, !insecure)
			} else {
				sr3, sysInfo, programs, err = scanner.RunEnrichment(a.IPAddress, user, password, !insecure)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "  [!] %s: winrm enrichment failed\n", a.IPAddress)
				enrichFailed++
				continue
			}

			if _, err := db.InsertScanRun(sr3); err != nil {
				return fmt.Errorf("storing enrichment scan: %w", err)
			}

			hostname, fqdn, environment, domainName, osFamily, osVersion, osBuild := scanner.EnrichmentToAssetFields(sysInfo)
			if err := db.UpdateAssetEnrichment(context, a.IPAddress, hostname, fqdn, environment, domainName, osFamily, osVersion, osBuild); err != nil {
				return fmt.Errorf("storing enrichment asset: %w", err)
			}

			findings := scanner.ProgramsToFindings(programs)
			for _, f := range findings {
				f.AssetID = existingID
				f.FingerprintHash = model.Fingerprint(f.Scanner, existingID, f.Title, f.Title)
				if _, _, err := db.UpsertFinding(&f); err != nil {
					return fmt.Errorf("storing enrichment finding: %w", err)
				}
			}
			if _, err := storeSoftwareFromPrograms(db, programs, existingID); err != nil {
				return err
			}

			if err := db.MarkAssetAuthenticated(existingID, 1, sr3.EndTime); err != nil {
				return fmt.Errorf("recording authenticated scan: %w", err)
			}

			fmt.Printf("  [+] %s: %s (%s), %d programs\n", a.IPAddress, hostname, osFamily, len(programs))
			enriched++
		}
		fmt.Printf("[+] Enriched %d hosts (%d failed)\n", enriched, enrichFailed)
		if enrichFailed > 0 {
			return fmt.Errorf("enrichment incomplete: %d of %d hosts failed", enrichFailed, enriched+enrichFailed)
		}
	}

	// --- IOC Correlation ---
	fmt.Println("\n[*] Correlating findings against IOC database...")
	matches, err := db.MatchFindingsAgainstIOCs(int64(1)) // default tenant
	if err != nil {
		return fmt.Errorf("correlating IOC findings: %w", err)
	} else {
		for _, m := range matches {
			if err := db.TagFindingIOCMatch(m.FindingID, m.IOC.Source); err != nil {
				return fmt.Errorf("storing IOC match: %w", err)
			}
		}
		fmt.Printf("[+] IOC correlation: %d matches found\n", len(matches))
	}

	// --- Summary ---
	fmt.Println()
	fmt.Println("Pipeline Complete")
	fmt.Println(strings.Repeat("=", 40))
	fmt.Printf("  Context:  %s\n", context)
	fmt.Printf("  Target:   %s\n", target)
	fmt.Printf("  Hosts:    %d discovered\n", len(assets))
	fmt.Printf("  Services: %d found\n", totalFindings)
	fmt.Printf("  Findings: %d stored\n", findingsInserted)
	if doEnrich {
		fmt.Println("  Enrich:   completed")
	}
	fmt.Println()
	fmt.Println("Run 'zds-core report summary' to view results.")
	return nil
}

func init() {
	pipelineCmd.Flags().String("context", "", "scan context (internal or external)")
	pipelineCmd.Flags().String("target", "", "target IP, host, or subnet")
	pipelineCmd.Flags().String("ports", "", "port list (default: nmap top 1000)")
	pipelineCmd.Flags().String("user", "", "WinRM username for enrichment (optional)")
	pipelineCmd.Flags().String("password", "", "WinRM password for enrichment (prefer --password-env)")
	pipelineCmd.Flags().String("password-env", "", "environment variable containing the WinRM password")
	pipelineCmd.Flags().Bool("insecure", false, "use HTTP/5985 for WinRM instead of HTTPS/5986")
	pipelineCmd.Flags().Bool("no-ping", false, "skip host discovery (-Pn) for hosts that block ICMP")
	rootCmd.AddCommand(pipelineCmd)
}
