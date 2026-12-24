package appsec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// sarifDocument represents the top-level SARIF 2.1.0 JSON structure.
type sarifDocument struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID         string          `json:"id"`
	Properties json.RawMessage `json:"properties"`
}

type sarifResult struct {
	RuleID    string           `json:"ruleId"`
	Level     string           `json:"level"`
	Message   sarifMessage     `json:"message"`
	Locations []sarifLocation  `json:"locations"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
	EndLine   int `json:"endLine"`
}

// ParseSARIF parses a SARIF 2.1.0 JSON document and returns findings.
func ParseSARIF(data []byte) ([]Finding, error) {
	var doc sarifDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("failed to parse sarif json: %w", err)
	}

	var findings []Finding
	now := time.Now()

	for _, run := range doc.Runs {
		toolName := run.Tool.Driver.Name

		// Build rule index for CWE lookup.
		ruleMap := make(map[string]sarifRule)
		for _, r := range run.Tool.Driver.Rules {
			ruleMap[r.ID] = r
		}

		for _, result := range run.Results {
			f := Finding{
				Tool:         toolName,
				FindingType:  "sast",
				Severity:     mapSARIFLevel(result.Level),
				Title:        result.Message.Text,
				Description:  result.Message.Text,
				RuleID:       result.RuleID,
				State:        "open",
				DiscoveredAt: now,
			}

			if len(result.Locations) > 0 {
				loc := result.Locations[0]
				f.FilePath = loc.PhysicalLocation.ArtifactLocation.URI
				f.LineNumber = loc.PhysicalLocation.Region.StartLine
				f.EndLine = loc.PhysicalLocation.Region.EndLine
			}

			// Extract CWE from rule properties if available.
			if rule, ok := ruleMap[result.RuleID]; ok && rule.Properties != nil {
				f.CWEID = extractCWE(rule.Properties)
			}

			f.Fingerprint = generateFingerprint(toolName, result.RuleID, f.FilePath, f.LineNumber)

			findings = append(findings, f)
		}
	}

	return findings, nil
}

// mapSARIFLevel converts a SARIF level to a severity string.
func mapSARIFLevel(level string) string {
	switch level {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "note":
		return "low"
	default:
		return "info"
	}
}

// extractCWE attempts to extract a CWE ID from rule properties JSON.
func extractCWE(raw json.RawMessage) string {
	var props map[string]interface{}
	if err := json.Unmarshal(raw, &props); err != nil {
		return ""
	}

	// Check common locations for CWE.
	if cwe, ok := props["cwe"].(string); ok {
		return cwe
	}
	if tags, ok := props["tags"].([]interface{}); ok {
		for _, tag := range tags {
			if s, ok := tag.(string); ok {
				if len(s) > 4 && s[:4] == "CWE-" {
					return s
				}
			}
		}
	}
	return ""
}

// generateFingerprint creates a dedup key from tool, rule, file, and line.
func generateFingerprint(tool, ruleID, file string, line int) string {
	input := fmt.Sprintf("%s|%s|%s|%d", tool, ruleID, file, line)
	hash := sha256.Sum256([]byte(input))
	return hex.EncodeToString(hash[:])
}
