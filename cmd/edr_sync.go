package cmd

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/edr"
	"github.com/saintzeroday/zds-core/edr/wazuh"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var edrSyncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Sync EDR data into ZDS (agents, alerts, vulns)",
	RunE:  runEDRSync,
}

func init() {
	edrCmd.AddCommand(edrSyncCmd)
	edrSyncCmd.Flags().String("provider", "wazuh", "EDR provider: wazuh, crowdstrike, sentinelone, defender")
	edrSyncCmd.Flags().String("url", "", "Wazuh Manager API URL")
	edrSyncCmd.Flags().String("user", "admin", "Wazuh API user")
	edrSyncCmd.Flags().String("password", "", "Wazuh API password")
	edrSyncCmd.Flags().Bool("insecure", false, "skip TLS verification for Wazuh API")
	edrSyncCmd.Flags().String("tenant", "default", "tenant slug")
	edrSyncCmd.Flags().String("type", "all", "sync type: agents, alerts, vulns, all")

	// Wazuh Indexer (OpenSearch) — required for alerts in Wazuh 4.x.
	edrSyncCmd.Flags().String("indexer-url", "", "Wazuh Indexer URL for alerts (e.g. https://localhost:9200)")
	edrSyncCmd.Flags().String("indexer-user", "", "Wazuh Indexer user")
	edrSyncCmd.Flags().String("indexer-password", "", "Wazuh Indexer password")

	// CrowdStrike flags
	edrSyncCmd.Flags().String("client-id", "", "CrowdStrike/Defender client ID")
	edrSyncCmd.Flags().String("client-secret", "", "CrowdStrike/Defender client secret")
	edrSyncCmd.Flags().String("base-url", "", "API base URL (provider-specific)")

	// SentinelOne flags
	edrSyncCmd.Flags().String("api-token", "", "SentinelOne API token")

	// Defender flags
	edrSyncCmd.Flags().String("azure-tenant-id", "", "Azure AD tenant ID (Defender)")
}

func runEDRSync(cmd *cobra.Command, _ []string) error {
	providerName, _ := cmd.Flags().GetString("provider")
	tenantSlug, _ := cmd.Flags().GetString("tenant")
	syncType, _ := cmd.Flags().GetString("type")

	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()

	tenant, err := db.GetTenantBySlug(tenantSlug)
	if err != nil {
		return fmt.Errorf("tenant %q not found: %w", tenantSlug, err)
	}

	// For backward compatibility, use direct Wazuh client when provider is "wazuh"
	// and legacy flags are set
	if providerName == "wazuh" {
		urlFlag, _ := cmd.Flags().GetString("url")
		passwordFlag, _ := cmd.Flags().GetString("password")
		if urlFlag != "" && passwordFlag != "" {
			return runWazuhLegacySync(cmd, db, tenant.ID, syncType)
		}
	}

	// Build config from flags
	config := buildProviderConfig(cmd, providerName)

	provider, err := edr.Get(providerName, config)
	if err != nil {
		return fmt.Errorf("creating %s provider: %w", providerName, err)
	}

	fmt.Fprintf(os.Stderr, "[*] authenticating to %s...\n", providerName)
	if err := provider.Authenticate(); err != nil {
		return fmt.Errorf("%s authentication failed: %w", providerName, err)
	}

	started := time.Now()

	switch syncType {
	case "agents":
		return syncProviderAgents(provider, db, tenant.ID, started)
	case "alerts":
		return syncProviderAlerts(provider, db, tenant.ID, started)
	case "vulns":
		return syncProviderVulns(provider, db, tenant.ID, started)
	case "all":
		var errs []string
		if err := syncProviderAgents(provider, db, tenant.ID, started); err != nil {
			fmt.Fprintf(os.Stderr, "[!] agent sync failed: %v\n", err)
			errs = append(errs, fmt.Sprintf("agents: %v", err))
		}
		if err := syncProviderAlerts(provider, db, tenant.ID, time.Now()); err != nil {
			fmt.Fprintf(os.Stderr, "[!] alert sync failed: %v\n", err)
			errs = append(errs, fmt.Sprintf("alerts: %v", err))
		}
		if err := syncProviderVulns(provider, db, tenant.ID, time.Now()); err != nil {
			fmt.Fprintf(os.Stderr, "[!] vuln sync failed: %v\n", err)
			errs = append(errs, fmt.Sprintf("vulns: %v", err))
		}
		if len(errs) > 0 {
			return fmt.Errorf("partial sync failure: %s", strings.Join(errs, "; "))
		}
		return nil
	default:
		return fmt.Errorf("unknown sync type %q (use agents, alerts, vulns, or all)", syncType)
	}
}

func buildProviderConfig(cmd *cobra.Command, provider string) map[string]string {
	config := map[string]string{}

	switch provider {
	case "wazuh":
		config["url"], _ = cmd.Flags().GetString("url")
		config["user"], _ = cmd.Flags().GetString("user")
		config["password"], _ = cmd.Flags().GetString("password")
		insecure, _ := cmd.Flags().GetBool("insecure")
		if insecure {
			config["insecure"] = "true"
		}
		// Wazuh 4.x serves alerts from the Indexer (OpenSearch), not the Manager
		// API. These are optional; without them, alert sync is skipped.
		config["indexer_url"], _ = cmd.Flags().GetString("indexer-url")
		config["indexer_user"], _ = cmd.Flags().GetString("indexer-user")
		config["indexer_password"], _ = cmd.Flags().GetString("indexer-password")
	case "crowdstrike":
		config["client_id"], _ = cmd.Flags().GetString("client-id")
		config["client_secret"], _ = cmd.Flags().GetString("client-secret")
		config["base_url"], _ = cmd.Flags().GetString("base-url")
	case "sentinelone":
		config["base_url"], _ = cmd.Flags().GetString("base-url")
		config["api_token"], _ = cmd.Flags().GetString("api-token")
	case "defender":
		config["tenant_id"], _ = cmd.Flags().GetString("azure-tenant-id")
		config["client_id"], _ = cmd.Flags().GetString("client-id")
		config["client_secret"], _ = cmd.Flags().GetString("client-secret")
	}

	return config
}

func syncProviderAgents(provider edr.EDRProvider, db *store.DB, tenantID int64, started time.Time) error {
	fmt.Fprintf(os.Stderr, "[*] syncing %s agents...\n", provider.Name())
	synced, err := edr.SyncEndpoints(provider, db, tenantID)
	if err != nil {
		recordSync(db, tenantID, "agents", "failed", 0, err.Error(), started)
		return fmt.Errorf("syncing agents: %w", err)
	}
	recordSync(db, tenantID, "agents", "completed", synced, "", started)
	fmt.Fprintf(os.Stderr, "[*] agents synced: %d\n", synced)
	return nil
}

func syncProviderAlerts(provider edr.EDRProvider, db *store.DB, tenantID int64, started time.Time) error {
	fmt.Fprintf(os.Stderr, "[*] syncing %s alerts...\n", provider.Name())
	synced, err := edr.SyncAlerts(provider, db, tenantID)
	if err != nil {
		recordSync(db, tenantID, "alerts", "failed", 0, err.Error(), started)
		return fmt.Errorf("syncing alerts: %w", err)
	}
	recordSync(db, tenantID, "alerts", "completed", synced, "", started)
	fmt.Fprintf(os.Stderr, "[*] alerts synced: %d\n", synced)
	return nil
}

func syncProviderVulns(provider edr.EDRProvider, db *store.DB, tenantID int64, started time.Time) error {
	fmt.Fprintf(os.Stderr, "[*] syncing %s vulnerabilities...\n", provider.Name())
	synced, err := edr.SyncVulns(provider, db, tenantID)
	if err != nil {
		recordSync(db, tenantID, "vulns", "failed", 0, err.Error(), started)
		return fmt.Errorf("syncing vulns: %w", err)
	}
	recordSync(db, tenantID, "vulns", "completed", synced, "", started)
	fmt.Fprintf(os.Stderr, "[*] vulnerabilities synced: %d\n", synced)
	return nil
}

// runWazuhLegacySync preserves the original Wazuh-specific sync path for backward compatibility.
func runWazuhLegacySync(cmd *cobra.Command, db *store.DB, tenantID int64, syncType string) error {
	url, _ := cmd.Flags().GetString("url")
	user, _ := cmd.Flags().GetString("user")
	password, _ := cmd.Flags().GetString("password")
	insecure, _ := cmd.Flags().GetBool("insecure")

	client := wazuh.NewClient(url, user, password, insecure)

	// Wazuh 4.x serves alerts from the Indexer (OpenSearch), not the Manager API.
	if indexerURL, _ := cmd.Flags().GetString("indexer-url"); indexerURL != "" {
		indexerUser, _ := cmd.Flags().GetString("indexer-user")
		indexerPassword, _ := cmd.Flags().GetString("indexer-password")
		client.SetIndexer(indexerURL, indexerUser, indexerPassword)
	}

	fmt.Fprintf(os.Stderr, "[*] authenticating to %s...\n", url)
	if err := client.Authenticate(); err != nil {
		return fmt.Errorf("wazuh authentication failed: %w", err)
	}

	switch syncType {
	case "agents":
		return syncAgents(client, db, tenantID)
	case "alerts":
		return syncAlerts(client, db, tenantID)
	case "vulns":
		return syncVulns(client, db, tenantID)
	case "all":
		var errs []string
		if err := syncAgents(client, db, tenantID); err != nil {
			fmt.Fprintf(os.Stderr, "[!] agent sync failed: %v\n", err)
			errs = append(errs, fmt.Sprintf("agents: %v", err))
		}
		if err := syncAlerts(client, db, tenantID); err != nil {
			fmt.Fprintf(os.Stderr, "[!] alert sync failed: %v\n", err)
			errs = append(errs, fmt.Sprintf("alerts: %v", err))
		}
		if err := syncVulns(client, db, tenantID); err != nil {
			fmt.Fprintf(os.Stderr, "[!] vuln sync failed: %v\n", err)
			errs = append(errs, fmt.Sprintf("vulns: %v", err))
		}
		if len(errs) > 0 {
			return fmt.Errorf("partial sync failure: %s", strings.Join(errs, "; "))
		}
		return nil
	default:
		return fmt.Errorf("unknown sync type %q (use agents, alerts, vulns, or all)", syncType)
	}
}

func syncAgents(client *wazuh.Client, db *store.DB, tenantID int64) error {
	started := time.Now()
	fmt.Fprintf(os.Stderr, "[*] syncing agents...\n")

	agents, _, err := client.ListAgents(500, 0)
	if err != nil {
		recordSync(db, tenantID, "agents", "failed", 0, err.Error(), started)
		return fmt.Errorf("fetching agents: %w", err)
	}

	synced := 0
	for _, a := range agents {
		if a.ID == "000" {
			continue // skip manager agent
		}

		// Upsert asset by IP
		now := time.Now()
		existing, lookupErr := db.GetAssetByIP("internal", a.IP, tenantID)
		if lookupErr != nil {
			// Create new asset
			asset := &model.Asset{
				TenantID:  tenantID,
				Context:   "internal",
				IPAddress: a.IP,
				Hostname:  a.Name,
				OSFamily:  a.OS.Platform,
				OSVersion: a.OS.Version,
				FirstSeen: now,
				LastSeen:  now,
			}
			assetID, insertErr := db.InsertAsset(asset)
			if insertErr != nil {
				fmt.Fprintf(os.Stderr, "[!] failed to insert asset for agent %s: %v\n", a.ID, insertErr)
				continue
			}
			if mapErr := db.SetEDRAgentMapping(a.ID, assetID, tenantID); mapErr != nil {
				fmt.Fprintf(os.Stderr, "[!] failed to map agent %s: %v\n", a.ID, mapErr)
			}
		} else {
			// Update existing asset via enrichment
			if updateErr := db.UpdateAssetEnrichment("internal", a.IP, a.Name, "", "", "", a.OS.Platform, a.OS.Version, ""); updateErr != nil {
				fmt.Fprintf(os.Stderr, "[!] failed to update asset for agent %s: %v\n", a.ID, updateErr)
				continue
			}
			if mapErr := db.SetEDRAgentMapping(a.ID, existing.ID, tenantID); mapErr != nil {
				fmt.Fprintf(os.Stderr, "[!] failed to map agent %s: %v\n", a.ID, mapErr)
			}
		}
		synced++
	}

	recordSync(db, tenantID, "agents", "completed", synced, "", started)
	fmt.Fprintf(os.Stderr, "[*] agents synced: %d\n", synced)
	return nil
}

func syncAlerts(client *wazuh.Client, db *store.DB, tenantID int64) error {
	started := time.Now()
	fmt.Fprintf(os.Stderr, "[*] syncing alerts...\n")

	alerts, _, err := client.ListAlerts(500, 0)
	if err != nil {
		recordSync(db, tenantID, "alerts", "failed", 0, err.Error(), started)
		return fmt.Errorf("fetching alerts: %w", err)
	}

	synced := 0
	for _, alert := range alerts {
		assetID, mapErr := db.GetEDRAgentMapping(alert.Agent.ID, tenantID)
		if mapErr != nil {
			continue // skip alerts for unmapped agents
		}

		severity := edr.WazuhLevelToSeverity(alert.Rule.Level)
		alertKey := alert.ID
		if alertKey == "" {
			alertKey = alert.Rule.ID
		}
		finding := &model.Finding{
			TenantID:        tenantID,
			AssetID:         assetID,
			Scanner:         "wazuh",
			Category:        "alert",
			Title:           fmt.Sprintf("[%s] %s", alert.Rule.ID, alert.Rule.Description),
			Severity:        severity,
			Evidence:        fmt.Sprintf("rule_id=%s level=%d", alert.Rule.ID, alert.Rule.Level),
			DiscoveredAt:    time.Now(),
			FingerprintHash: model.Fingerprint("wazuh", assetID, "alert", alertKey),
		}
		if _, _, insertErr := db.UpsertFinding(finding); insertErr != nil {
			fmt.Fprintf(os.Stderr, "[!] failed to insert alert finding: %v\n", insertErr)
			continue
		}
		synced++
	}

	recordSync(db, tenantID, "alerts", "completed", synced, "", started)
	fmt.Fprintf(os.Stderr, "[*] alerts synced: %d\n", synced)
	return nil
}

func syncVulns(client *wazuh.Client, db *store.DB, tenantID int64) error {
	started := time.Now()
	fmt.Fprintf(os.Stderr, "[*] syncing vulnerabilities...\n")

	mappings, err := db.ListEDRAgentMappings(tenantID)
	if err != nil {
		recordSync(db, tenantID, "vulns", "failed", 0, err.Error(), started)
		return fmt.Errorf("listing agent mappings: %w", err)
	}

	synced := 0
	for _, m := range mappings {
		vulns, _, vulnErr := client.ListAgentVulns(m.WazuhAgentID, 500, 0)
		if vulnErr != nil {
			fmt.Fprintf(os.Stderr, "[!] failed to get vulns for agent %s: %v\n", m.WazuhAgentID, vulnErr)
			continue
		}

		for _, v := range vulns {
			severity := v.Severity
			if severity == "" {
				severity = "info"
			}
			finding := &model.Finding{
				TenantID:        tenantID,
				AssetID:         m.AssetID,
				Scanner:         "wazuh",
				Category:        "vulnerability",
				Title:           fmt.Sprintf("%s — %s %s", v.CVE, v.Name, v.Version),
				Severity:        severity,
				CVEID:           v.CVE,
				Evidence:        fmt.Sprintf("package=%s version=%s", v.Name, v.Version),
				DiscoveredAt:    time.Now(),
				FingerprintHash: model.Fingerprint("wazuh", m.AssetID, v.CVE, v.Name),
			}
			if _, _, insertErr := db.UpsertFinding(finding); insertErr != nil {
				fmt.Fprintf(os.Stderr, "[!] failed to insert vuln finding: %v\n", insertErr)
				continue
			}
			synced++
		}
	}

	recordSync(db, tenantID, "vulns", "completed", synced, "", started)
	fmt.Fprintf(os.Stderr, "[*] vulnerabilities synced: %d\n", synced)
	return nil
}

func recordSync(db *store.DB, tenantID int64, syncType, status string, items int, errMsg string, started time.Time) {
	s := &model.EDRSync{
		TenantID:    tenantID,
		SyncType:    syncType,
		Status:      status,
		ItemsSynced: items,
		ErrorMsg:    errMsg,
		StartedAt:   started,
		CompletedAt: time.Now(),
	}
	if _, err := db.InsertEDRSync(s); err != nil {
		fmt.Fprintf(os.Stderr, "[!] failed to record sync: %v\n", err)
	}
}
