package redteam

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ImportCSV parses a CSV of pentest findings. Expected columns:
// title, severity, cvss_score, cve_id, cwe_id, affected_assets (semicolon-separated),
// description, remediation, mitre_ids (semicolon-separated)
func ImportCSV(data []byte, engagementID, tenantID int64) ([]PentestFinding, error) {
	r := csv.NewReader(strings.NewReader(string(data)))

	// read and discard header
	header, err := r.Read()
	if err != nil {
		if err == io.EOF {
			return nil, nil
		}
		return nil, fmt.Errorf("reading csv header: %w", err)
	}
	if len(header) < 9 {
		return nil, fmt.Errorf("csv requires at least 9 columns, got %d", len(header))
	}

	var findings []PentestFinding
	now := time.Now()

	for {
		record, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return findings, fmt.Errorf("reading csv row: %w", err)
		}
		if len(record) < 9 {
			continue
		}

		cvss, _ := strconv.ParseFloat(strings.TrimSpace(record[2]), 64)

		var assets []string
		if record[5] != "" {
			for _, a := range strings.Split(record[5], ";") {
				a = strings.TrimSpace(a)
				if a != "" {
					assets = append(assets, a)
				}
			}
		}

		var mitreIDs []string
		if record[8] != "" {
			for _, m := range strings.Split(record[8], ";") {
				m = strings.TrimSpace(m)
				if m != "" {
					mitreIDs = append(mitreIDs, m)
				}
			}
		}

		findings = append(findings, PentestFinding{
			TenantID:       tenantID,
			EngagementID:   engagementID,
			Title:          strings.TrimSpace(record[0]),
			Severity:       strings.TrimSpace(record[1]),
			CVSSScore:      cvss,
			CVEID:          strings.TrimSpace(record[3]),
			CWEID:          strings.TrimSpace(record[4]),
			AffectedAssets: assets,
			Description:    strings.TrimSpace(record[6]),
			Remediation:    strings.TrimSpace(record[7]),
			MitreIDs:       mitreIDs,
			Status:         "open",
			DiscoveredAt:   now,
		})
	}

	return findings, nil
}

// ImportJSON parses a JSON array of pentest findings.
func ImportJSON(data []byte, engagementID, tenantID int64) ([]PentestFinding, error) {
	var findings []PentestFinding
	if err := json.Unmarshal(data, &findings); err != nil {
		return nil, fmt.Errorf("parsing json findings: %w", err)
	}

	now := time.Now()
	for i := range findings {
		findings[i].TenantID = tenantID
		findings[i].EngagementID = engagementID
		if findings[i].Status == "" {
			findings[i].Status = "open"
		}
		if findings[i].DiscoveredAt.IsZero() {
			findings[i].DiscoveredAt = now
		}
	}

	return findings, nil
}

// atomicResult is the JSON structure from Atomic Red Team output.
type atomicResult struct {
	TechniqueID   string `json:"technique_id"`
	TechniqueName string `json:"technique_name"`
	TestName      string `json:"test_name"`
	Result        string `json:"result"`
	DetectionTime float64 `json:"detection_time"`
	Details       string `json:"details"`
}

// ImportAtomicRedTeam parses Atomic Red Team JSON output into BAS results.
func ImportAtomicRedTeam(data []byte, engagementID, tenantID int64) ([]BASResult, error) {
	var raw []atomicResult
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parsing atomic red team json: %w", err)
	}

	now := time.Now()
	results := make([]BASResult, 0, len(raw))
	for _, r := range raw {
		results = append(results, BASResult{
			TenantID:      tenantID,
			EngagementID:  engagementID,
			Tool:          "atomic_red_team",
			TechniqueID:   r.TechniqueID,
			TechniqueName: r.TechniqueName,
			TestName:      r.TestName,
			Result:        r.Result,
			DetectionTime: r.DetectionTime,
			Details:       r.Details,
			ExecutedAt:    now,
		})
	}

	return results, nil
}
