package cmd

import (
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/scanner"
	"github.com/saintzeroday/zds-core/store"
)

// truncate shortens a string to max characters, adding "..." if truncated.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

// displayHostname returns a human-readable hostname, substituting "(none)" for empty strings.
func displayHostname(hostname string) string {
	if hostname == "" {
		return "(none)"
	}
	return hostname
}

// storeSoftwareFromPrograms populates the software table from enrichment results.
func storeSoftwareFromPrograms(db *store.DB, programs []scanner.InstalledProgram, assetID int64) (int, error) {
	now := time.Now()
	var count int
	for _, p := range programs {
		if p.DisplayName == "" {
			continue
		}
		sw := model.Software{
			AssetID:      assetID,
			Name:         p.DisplayName,
			Vendor:       p.Publisher,
			Version:      p.DisplayVersion,
			Source:       "winrm",
			SoftwareType: "application",
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		if _, _, err := db.UpsertSoftware(&sw); err != nil {
			return count, fmt.Errorf("storing software inventory: %w", err)
		}
		count++
	}
	return count, nil
}
