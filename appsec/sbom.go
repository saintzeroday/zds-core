package appsec

import (
	"encoding/json"
	"fmt"
	"strings"
)

// cycloneDXBOM represents a CycloneDX 1.4 SBOM document.
type cycloneDXBOM struct {
	BOMFormat   string             `json:"bomFormat"`
	SpecVersion string             `json:"specVersion"`
	Components  []cycloneDXComponent `json:"components"`
}

type cycloneDXComponent struct {
	Type     string             `json:"type"`
	Name     string             `json:"name"`
	Version  string             `json:"version"`
	PURL     string             `json:"purl"`
	Licenses []cycloneDXLicense `json:"licenses"`
}

type cycloneDXLicense struct {
	License cycloneDXLicenseEntry `json:"license"`
}

type cycloneDXLicenseEntry struct {
	ID string `json:"id"`
}

// spdxDocument represents an SPDX 2.3 JSON document.
type spdxDocument struct {
	SPDXVersion string        `json:"spdxVersion"`
	Packages    []spdxPackage `json:"packages"`
}

type spdxPackage struct {
	Name             string `json:"name"`
	VersionInfo      string `json:"versionInfo"`
	DownloadLocation string `json:"downloadLocation"`
	LicenseConcluded string `json:"licenseConcluded"`
}

// ParseCycloneDXSBOM parses a CycloneDX JSON SBOM and returns components.
func ParseCycloneDXSBOM(data []byte) ([]SBOMComponent, error) {
	var bom cycloneDXBOM
	if err := json.Unmarshal(data, &bom); err != nil {
		return nil, fmt.Errorf("failed to parse cyclonedx sbom: %w", err)
	}

	var components []SBOMComponent
	for _, c := range bom.Components {
		comp := SBOMComponent{
			Name:    c.Name,
			Version: c.Version,
			Type:    c.Type,
			PURL:    c.PURL,
		}

		if len(c.Licenses) > 0 {
			comp.License = c.Licenses[0].License.ID
		}

		// Infer package manager from PURL.
		comp.PackageManager = inferPackageManager(c.PURL)

		components = append(components, comp)
	}

	return components, nil
}

// ParseSPDXSBOM parses an SPDX JSON document and returns components.
func ParseSPDXSBOM(data []byte) ([]SBOMComponent, error) {
	var doc spdxDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("failed to parse spdx sbom: %w", err)
	}

	var components []SBOMComponent
	for _, pkg := range doc.Packages {
		comp := SBOMComponent{
			Name:    pkg.Name,
			Version: pkg.VersionInfo,
			Type:    "library",
			License: pkg.LicenseConcluded,
		}

		components = append(components, comp)
	}

	return components, nil
}

// ComponentSummary returns a count of components by package manager.
func ComponentSummary(components []SBOMComponent) map[string]int {
	summary := make(map[string]int)
	for _, c := range components {
		key := c.PackageManager
		if key == "" {
			key = "unknown"
		}
		summary[key]++
	}
	return summary
}

// LicenseRisk classifies a license string by risk level.
func LicenseRisk(license string) string {
	if license == "" {
		return "critical"
	}

	lower := strings.ToLower(license)

	// Permissive licenses — low risk.
	permissive := []string{"mit", "apache", "bsd", "isc", "unlicense", "cc0", "wtfpl", "0bsd"}
	for _, p := range permissive {
		if strings.Contains(lower, p) {
			return "low"
		}
	}

	// LGPL — medium risk.
	if strings.Contains(lower, "lgpl") {
		return "medium"
	}

	// GPL variants (not LGPL) — high risk.
	if strings.Contains(lower, "gpl") {
		return "high"
	}

	// AGPL — critical risk.
	if strings.Contains(lower, "agpl") {
		return "critical"
	}

	// Unknown license — critical risk.
	return "critical"
}

// inferPackageManager extracts the package manager from a PURL string.
func inferPackageManager(purl string) string {
	if purl == "" {
		return ""
	}

	// PURL format: pkg:type/namespace/name@version
	trimmed := strings.TrimPrefix(purl, "pkg:")
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) == 0 {
		return ""
	}

	switch parts[0] {
	case "npm":
		return "npm"
	case "pypi":
		return "pip"
	case "golang":
		return "go"
	case "maven":
		return "maven"
	case "cargo":
		return "cargo"
	case "nuget":
		return "nuget"
	case "gem":
		return "gem"
	default:
		return parts[0]
	}
}
