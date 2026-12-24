package cmd

import (
	"fmt"
	"os"
	"time"

	"github.com/saintzeroday/zds-core/diamond"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var diamondBuildCmd = &cobra.Command{
	Use:   "build",
	Short: "Auto-build diamond events from recent findings, alerts, and incidents",
	Run: func(cmd *cobra.Command, args []string) {
		days, _ := cmd.Flags().GetInt("days")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)
		since := time.Now().AddDate(0, 0, -days)
		builder := diamond.NewBuilder()
		created := 0

		// Build from findings.
		findings, err := db.ListFindingsFiltered(tid, "", "", "", "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: listing findings: %v\n", err)
		}
		for _, f := range findings {
			if f.DiscoveredAt.Before(since) {
				continue
			}
			// Get asset for hostname.
			var hostname string
			asset, err := db.GetAsset(f.AssetID)
			if err == nil && asset != nil {
				hostname = asset.Hostname
				if hostname == "" {
					hostname = asset.IPAddress
				}
			}

			ev := builder.FromFinding(tid, f.Title, f.Severity, f.CVEID, "", hostname, f.ID, nil)
			techJSON := diamond.MarshalTechniqueIDs(ev.TechniqueIDs)
			_, err = db.InsertDiamondEvent(
				tid, 0, ev.Timestamp, ev.Phase, ev.Adversary,
				ev.Infrastructure, ev.Capability, ev.Victim, techJSON,
				ev.SourceType, ev.SourceID, ev.Confidence, ev.Notes, ev.CreatedBy,
			)
			if err == nil {
				created++
			}
		}

		// Build from ITDR alerts.
		alerts, err := db.ListIdentityAlerts(tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: listing ITDR alerts: %v\n", err)
		}
		for _, a := range alerts {
			if a.CreatedAt.Before(since) {
				continue
			}
			ev := diamond.DiamondEvent{
				TenantID:   tid,
				Timestamp:  a.CreatedAt,
				Phase:      diamond.PhaseLateralMovement,
				Adversary:  "unknown",
				Capability: a.ThreatType,
				Victim:     a.UserID,
				SourceType: diamond.SourceITDRAlert,
				SourceID:   a.ID,
				Confidence: 0.7,
				Notes:      a.Description,
				CreatedBy:  "auto",
			}

			// Map threat types to phases.
			switch a.ThreatType {
			case "brute_force", "credential_spray", "mfa_bypass":
				ev.Phase = diamond.PhaseDeliver
			case "privilege_escalation":
				ev.Phase = diamond.PhaseExploit
			case "golden_ticket":
				ev.Phase = diamond.PhasePersistence
			}

			techJSON := diamond.MarshalTechniqueIDs(ev.TechniqueIDs)
			_, err = db.InsertDiamondEvent(
				tid, 0, ev.Timestamp, ev.Phase, ev.Adversary,
				ev.Infrastructure, ev.Capability, ev.Victim, techJSON,
				ev.SourceType, ev.SourceID, ev.Confidence, ev.Notes, ev.CreatedBy,
			)
			if err == nil {
				created++
			}
		}

		// Build from AD scan results.
		adResults, err := db.ListADScanResults(tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: listing AD results: %v\n", err)
		}
		for _, ar := range adResults {
			if ar.ScannedAt.Before(since) {
				continue
			}
			for _, check := range ar.Results {
				if check.Status == "pass" {
					continue
				}
				phase := diamond.PhaseExploit
				if len(check.MITREIDs) > 0 {
					if p := diamond.PhaseForTechnique(check.MITREIDs[0]); p != "" {
						phase = p
					}
				}
				techJSON := diamond.MarshalTechniqueIDs(check.MITREIDs)
				_, err = db.InsertDiamondEvent(
					tid, 0, ar.ScannedAt, phase, "unknown",
					ar.ServerAddress, check.Title, ar.ServerAddress, techJSON,
					diamond.SourceADResult, ar.ID, 0.8, check.Evidence, "auto",
				)
				if err == nil {
					created++
				}
			}
		}

		fmt.Printf("Built %d diamond events from data in the last %d days\n", created, days)
	},
}

func init() {
	diamondBuildCmd.Flags().Int("days", 7, "look back N days")
	diamondBuildCmd.Flags().String("tenant", "default", "tenant slug")
	diamondCmd.AddCommand(diamondBuildCmd)
}
