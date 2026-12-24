package cmd

import (
	"fmt"
	"os"
	"time"

	"github.com/saintzeroday/zds-core/connector"
	_ "github.com/saintzeroday/zds-core/connector/nessus"
	_ "github.com/saintzeroday/zds-core/connector/nuclei"
	_ "github.com/saintzeroday/zds-core/connector/openvas"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var connectorCmd = &cobra.Command{
	Use:   "connector",
	Short: "Import results from external scanners (Nessus, Nuclei, OpenVAS)",
}

var connectorImportCmd = &cobra.Command{
	Use:   "import",
	Short: "Import a scanner result file and store its findings",
	RunE: func(cmd *cobra.Command, args []string) error {
		tool, _ := cmd.Flags().GetString("tool")
		file, _ := cmd.Flags().GetString("file")
		format, _ := cmd.Flags().GetString("format")
		context, _ := cmd.Flags().GetString("context")
		tenantID, _ := cmd.Flags().GetInt64("tenant")
		if tenantID == 0 {
			tenantID = 1
		}

		data, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("reading %s: %w", file, err)
		}

		conn, err := connector.Get(tool, nil)
		if err != nil {
			return err
		}
		findings, err := conn.ImportFile(data, format)
		if err != nil {
			return fmt.Errorf("parsing %s output: %w", tool, err)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("opening database: %w", err)
		}
		defer db.Close()

		stored, skipped := 0, 0
		assetCache := map[string]int64{}
		for _, nf := range findings {
			assetID := ensureScanAsset(db, assetCache, context, nf.HostIP, nf.Hostname, tenantID)
			if assetID == 0 {
				skipped++
				continue
			}
			loc := fmt.Sprintf("%s:%d/%s", nf.HostIP, nf.Port, nf.Protocol)
			primary := nf.CVEID
			if primary == "" {
				primary = nf.SourceID
			}
			f := &model.Finding{
				TenantID:        tenantID,
				AssetID:         assetID,
				Scanner:         nf.SourceTool,
				Category:        "vulnerability",
				Title:           nf.Title,
				Severity:        normalizeSeverity(nf.Severity),
				CVEID:           nf.CVEID,
				CVSSBaseScore:   nf.CVSSScore,
				Port:            nf.Port,
				Protocol:        nf.Protocol,
				Service:         nf.Service,
				Evidence:        nf.Evidence,
				DiscoveredAt:    time.Now(),
				FingerprintHash: model.Fingerprint(nf.SourceTool, assetID, loc, primary),
			}
			if _, _, err := db.UpsertFinding(f); err != nil {
				fmt.Fprintf(os.Stderr, "[!] failed to store finding %q: %v\n", nf.Title, err)
				skipped++
				continue
			}
			stored++
		}

		fmt.Printf("[+] %s import: %d findings parsed, %d stored, %d skipped\n", tool, len(findings), stored, skipped)
		return nil
	},
}

// ensureScanAsset returns an asset id for a scanned host, creating it on first
// sight so imported findings have a parent (asset_id is a required FK). A blank
// host maps to a single "imported-scan" placeholder asset.
func ensureScanAsset(db *store.DB, cache map[string]int64, context, ip, hostname string, tenantID int64) int64 {
	key := ip
	if key == "" {
		key = "imported-scan"
	}
	if id, ok := cache[key]; ok {
		return id
	}
	if ip != "" {
		if a, err := db.GetAssetByIP(context, ip, tenantID); err == nil && a != nil {
			cache[key] = a.ID
			return a.ID
		}
	}
	now := time.Now()
	host := hostname
	if host == "" {
		host = key
	}
	a := &model.Asset{
		TenantID:  tenantID,
		Context:   context,
		IPAddress: ip,
		Hostname:  host,
		AssetType: "host",
		FirstSeen: now,
		LastSeen:  now,
	}
	id, err := db.InsertAsset(a)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] failed to create asset for %s: %v\n", key, err)
		return 0
	}
	cache[key] = id
	return id
}

func normalizeSeverity(s string) string {
	switch s {
	case "critical", "high", "medium", "low", "info":
		return s
	case "":
		return "info"
	default:
		return s
	}
}

func init() {
	connectorImportCmd.Flags().String("tool", "", "scanner: nessus, nuclei, openvas (required)")
	connectorImportCmd.Flags().String("file", "", "path to the scanner result file (required)")
	connectorImportCmd.Flags().String("format", "", "result format hint (tool-specific, e.g. jsonl)")
	connectorImportCmd.Flags().String("context", "external", "asset context: internal or external")
	connectorImportCmd.Flags().Int64("tenant", 1, "tenant ID")
	_ = connectorImportCmd.MarkFlagRequired("tool")
	_ = connectorImportCmd.MarkFlagRequired("file")
	connectorCmd.AddCommand(connectorImportCmd)
	rootCmd.AddCommand(connectorCmd)
}
