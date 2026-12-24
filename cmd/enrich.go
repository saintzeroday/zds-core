package cmd

import (
	"fmt"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/scanner"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

func runEnrich(context string) func(cmd *cobra.Command, args []string) error {
	return func(cmd *cobra.Command, args []string) error {
		target, _ := cmd.Flags().GetString("target")
		if target == "" {
			return fmt.Errorf("--target is required")
		}
		user, _ := cmd.Flags().GetString("user")
		if user == "" {
			return fmt.Errorf("--user is required")
		}
		password, err := resolveCommandPassword(cmd, true)
		if err != nil {
			return err
		}

		insecure, _ := cmd.Flags().GetBool("insecure")

		fmt.Printf("[*] Running %s enrichment against %s via WinRM\n", context, target)

		sr, sysInfo, programs, err := scanner.RunEnrichmentContext(cmd.Context(), target, user, password, !insecure)
		if err != nil {
			return fmt.Errorf("winrm enrichment failed")
		}

		fmt.Printf("[+] Enrichment completed in %.1fs\n",
			sr.EndTime.Sub(sr.StartTime).Seconds())
		fmt.Printf("[+] Artifacts saved: %s\n", sr.ArtifactPaths)

		db, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("opening database: %w", err)
		}
		defer db.Close()

		srID, err := db.InsertScanRun(sr)
		if err != nil {
			return fmt.Errorf("saving scan run: %w", err)
		}
		sr.ID = srID

		// Asset must exist from prior discover/scan
		existing, err := db.GetAssetByIP(context, target, 1)
		if err != nil {
			return fmt.Errorf("looking up asset: %w", err)
		}
		if existing == nil {
			return fmt.Errorf("no asset found for %s in %s context; run discover first", target, context)
		}

		hostname, fqdn, environment, domainName, osFamily, osVersion, osBuild := scanner.EnrichmentToAssetFields(sysInfo)

		if err := db.UpdateAssetEnrichment(context, target, hostname, fqdn, environment, domainName, osFamily, osVersion, osBuild); err != nil {
			return fmt.Errorf("updating asset enrichment: %w", err)
		}

		findings := scanner.ProgramsToFindings(programs)
		batch := make([]*model.Finding, 0, len(findings))
		for i := range findings {
			f := &findings[i]
			f.AssetID = existing.ID
			f.FingerprintHash = model.Fingerprint(f.Scanner, existing.ID, f.Title, f.Title)
			batch = append(batch, f)
		}
		if _, _, err := db.UpsertFindings(batch); err != nil {
			return fmt.Errorf("storing enrichment findings: %w", err)
		}
		findingsInserted := len(findings)

		softwareStored, err := storeSoftwareFromPrograms(db, programs, existing.ID)
		if err != nil {
			return err
		}

		if err := db.MarkAssetAuthenticated(existing.ID, existing.TenantID, sr.EndTime); err != nil {
			return fmt.Errorf("recording authenticated scan: %w", err)
		}

		fmt.Printf("[+] Host: %s (%s)\n", hostname, fqdn)
		fmt.Printf("[+] OS: %s (%s build %s)\n", osFamily, osVersion, osBuild)
		fmt.Printf("[+] Environment: %s (%s)\n", environment, domainName)
		fmt.Printf("[+] Software: %d programs detected, %d findings stored, %d software records\n", len(programs), findingsInserted, softwareStored)
		return nil
	}
}
