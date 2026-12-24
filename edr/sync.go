package edr

import (
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
)

// SyncEndpoints fetches endpoints from the provider and upserts them as assets.
func SyncEndpoints(provider EDRProvider, db *store.DB, tenantID int64) (int, error) {
	offset := 0
	limit := 500
	synced := 0
	errors := 0

	for {
		endpoints, total, err := provider.ListEndpoints(limit, offset)
		if err != nil {
			return synced, fmt.Errorf("listing endpoints from %s: %w", provider.Name(), err)
		}

		for _, ep := range endpoints {
			if ep.IP == "" {
				continue
			}

			now := time.Now()
			existing, lookupErr := db.GetAssetByIP("internal", ep.IP, tenantID)
			if lookupErr != nil {
				// Create new asset
				asset := &model.Asset{
					TenantID:  tenantID,
					Context:   "internal",
					IPAddress: ep.IP,
					Hostname:  ep.Hostname,
					OSFamily:  ep.OSFamily,
					OSVersion: ep.OSVersion,
					FirstSeen: now,
					LastSeen:  now,
				}
				if ep.AgentVersion != "" {
					asset.AgentInstalled = true
					asset.AgentVersion = ep.AgentVersion
					asset.AgentLastHeartbeat = ep.LastSeen
				}
				assetID, insertErr := db.InsertAsset(asset)
				if insertErr != nil {
					errors++
					continue
				}
				if mapErr := db.SetEDRAgentMapping(ep.ExternalID, assetID, tenantID); mapErr != nil {
					errors++
					continue
				}
			} else {
				// Update existing asset
				if updateErr := db.UpdateAssetEnrichment("internal", ep.IP, ep.Hostname, "", "", "", ep.OSFamily, ep.OSVersion, ""); updateErr != nil {
					errors++
					continue
				}
				if mapErr := db.SetEDRAgentMapping(ep.ExternalID, existing.ID, tenantID); mapErr != nil {
					errors++
					continue
				}
			}
			synced++
		}

		offset += limit
		if offset >= total || len(endpoints) == 0 {
			break
		}
	}

	if errors > 0 {
		return synced, fmt.Errorf("synced %d agents, %d errors", synced, errors)
	}
	return synced, nil
}

// SyncAlerts fetches alerts from the provider and upserts them as findings.
func SyncAlerts(provider EDRProvider, db *store.DB, tenantID int64) (int, error) {
	offset := 0
	limit := 500
	synced := 0

	for {
		alerts, total, err := provider.ListAlerts(limit, offset)
		if err != nil {
			return synced, fmt.Errorf("listing alerts from %s: %w", provider.Name(), err)
		}

		for _, alert := range alerts {
			assetID, mapErr := db.GetEDRAgentMapping(alert.EndpointID, tenantID)
			if mapErr != nil {
				continue // skip alerts for unmapped agents
			}

			finding := &model.Finding{
				TenantID:        tenantID,
				AssetID:         assetID,
				Scanner:         provider.Name(),
				Category:        "alert",
				Title:           alert.Title,
				Severity:        alert.Severity,
				Evidence:        alert.Description,
				DiscoveredAt:    alert.Timestamp,
				FingerprintHash: model.Fingerprint(provider.Name(), assetID, "alert", alert.ExternalID),
			}
			if _, _, insertErr := db.UpsertFinding(finding); insertErr != nil {
				continue
			}
			synced++
		}

		offset += limit
		if offset >= total || len(alerts) == 0 {
			break
		}
	}

	return synced, nil
}

// SyncVulns fetches vulnerabilities from the provider and upserts them as findings.
func SyncVulns(provider EDRProvider, db *store.DB, tenantID int64) (int, error) {
	mappings, err := db.ListEDRAgentMappings(tenantID)
	if err != nil {
		return 0, fmt.Errorf("listing agent mappings: %w", err)
	}

	synced := 0
	for _, m := range mappings {
		offset := 0
		limit := 500

		for {
			vulns, total, vulnErr := provider.ListVulnerabilities(m.WazuhAgentID, limit, offset)
			if vulnErr != nil {
				break
			}

			for _, v := range vulns {
				severity := v.Severity
				if severity == "" {
					severity = "info"
				}
				finding := &model.Finding{
					TenantID:        tenantID,
					AssetID:         m.AssetID,
					Scanner:         provider.Name(),
					Category:        "vulnerability",
					Title:           fmt.Sprintf("%s — %s %s", v.CVE, v.PackageName, v.Version),
					Severity:        severity,
					CVEID:           v.CVE,
					Evidence:        fmt.Sprintf("package=%s version=%s", v.PackageName, v.Version),
					DiscoveredAt:    time.Now(),
					FingerprintHash: model.Fingerprint(provider.Name(), m.AssetID, v.CVE, v.PackageName),
				}
				if v.CVSS3Score > 0 {
					finding.CVSSBaseScore = v.CVSS3Score
				}
				if _, _, insertErr := db.UpsertFinding(finding); insertErr != nil {
					continue
				}
				synced++
			}

			offset += limit
			if offset >= total || len(vulns) == 0 {
				break
			}
		}
	}

	return synced, nil
}
