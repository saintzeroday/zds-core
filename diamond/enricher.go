package diamond

import (
	"encoding/json"

	"github.com/saintzeroday/zds-core/store"
)

// TechniqueEnricher collects MITRE ATT&CK technique IDs from all ZDS sources
// related to a finding and its asset.
type TechniqueEnricher struct {
	db *store.DB
}

// NewTechniqueEnricher creates a new TechniqueEnricher.
func NewTechniqueEnricher(db *store.DB) *TechniqueEnricher {
	return &TechniqueEnricher{db: db}
}

// EnrichFindingTechniques collects all MITRE technique IDs related to a finding's asset.
// It queries EDR alerts, AD scan results, and attack path results for techniques
// associated with the same asset.
func (te *TechniqueEnricher) EnrichFindingTechniques(tenantID, findingID, assetID int64) ([]string, error) {
	seen := make(map[string]bool)
	var techniques []string

	add := func(ids []string) {
		for _, id := range ids {
			if id != "" && !seen[id] {
				// Only include techniques we actually know about.
				if _, _, ok := LookupTechnique(id); ok {
					seen[id] = true
					techniques = append(techniques, id)
				}
			}
		}
	}

	// 1. EDR alerts linked to the same asset via hostname/IP.
	edrFindings, err := te.db.ListEDRFindings(tenantID, "", "alert", "", 0)
	if err == nil {
		for _, f := range edrFindings {
			if f.AssetID == assetID {
				// Parse raw_output for MITRE IDs if stored there.
				// EDR findings don't directly store technique IDs in a field,
				// but normalized alerts have MITREIDs. We check the evidence field.
				var mitreIDs []string
				if err := json.Unmarshal([]byte(f.Evidence), &mitreIDs); err == nil {
					add(mitreIDs)
				}
			}
		}
	}

	// 2. AD scan results — iterate parsed check results and collect MITRE IDs from failures.
	adResults, err := te.db.ListADScanResults(tenantID)
	if err == nil {
		for _, result := range adResults {
			for _, check := range result.Results {
				if check.Status == "fail" {
					add(check.MITREIDs)
				}
			}
		}
	}

	// 3. Attack path results — extract techniques from path steps.
	analysisResults, err := te.db.ListAnalysisResults(tenantID)
	if err == nil {
		for _, ar := range analysisResults {
			var paths []struct {
				Steps []struct {
					Technique struct {
						ID string `json:"id"`
					} `json:"technique"`
				} `json:"steps"`
			}
			if err := json.Unmarshal([]byte(ar.PathsJSON), &paths); err == nil {
				for _, path := range paths {
					for _, step := range path.Steps {
						if step.Technique.ID != "" {
							add([]string{step.Technique.ID})
						}
					}
				}
			}
		}
	}

	return techniques, nil
}
