package feed

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/saintzeroday/zds-core/model"
)

// Vulnrichment CVE 5.0 structures
type vrCVE struct {
	CVEMetadata vrMetadata   `json:"cveMetadata"`
	Containers  vrContainers `json:"containers"`
}

type vrMetadata struct {
	CVEID string `json:"cveId"`
	State string `json:"state"`
}

type vrContainers struct {
	CNA vrCNA   `json:"cna"`
	ADP []vrADP `json:"adp"`
}

type vrCNA struct {
	Title        string           `json:"title"`
	Descriptions []vrDescription  `json:"descriptions"`
	Metrics      []vrMetric       `json:"metrics"`
	ProblemTypes []vrProblemType  `json:"problemTypes"`
	References   []vrReference    `json:"references"`
}

type vrADP struct {
	ProviderMetadata vrProvider   `json:"providerMetadata"`
	Title            string       `json:"title"`
	Metrics          []vrMetric   `json:"metrics"`
	Affected         []vrAffected `json:"affected"`
}

type vrProvider struct {
	ShortName string `json:"shortName"`
}

type vrDescription struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type vrMetric struct {
	CVSSv31 *vrCVSS      `json:"cvssV3_1,omitempty"`
	CVSSv40 *vrCVSS      `json:"cvssV4_0,omitempty"`
	Other   *vrOtherData `json:"other,omitempty"`
}

type vrCVSS struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
}

type vrOtherData struct {
	Type    string          `json:"type"`
	Content json.RawMessage `json:"content"`
}

type vrSSVCContent struct {
	Options []map[string]string `json:"options"`
}

type vrProblemType struct {
	Descriptions []vrCWEDescription `json:"descriptions"`
}

type vrCWEDescription struct {
	CWEID       string `json:"cweId"`
	Description string `json:"description"`
	Lang        string `json:"lang"`
	Type        string `json:"type"`
}

type vrReference struct {
	URL string `json:"url"`
}

type vrAffected struct {
	Vendor  string   `json:"vendor"`
	Product string   `json:"product"`
	CPEs    []string `json:"cpes"`
}

// ParseVulnrichmentCVE parses a single Vulnrichment CVE 5.0 JSON file.
func ParseVulnrichmentCVE(data []byte) (*model.Vulnerability, error) {
	var cve vrCVE
	if err := json.Unmarshal(data, &cve); err != nil {
		return nil, fmt.Errorf("parsing vulnrichment cve: %w", err)
	}

	if cve.CVEMetadata.CVEID == "" {
		return nil, nil
	}

	v := model.Vulnerability{
		CVEID:  cve.CVEMetadata.CVEID,
		Source: "vulnrichment",
	}

	// CNA data
	v.Title = cve.Containers.CNA.Title
	for _, d := range cve.Containers.CNA.Descriptions {
		if d.Lang == "en" {
			v.Description = d.Value
			break
		}
	}

	// CNA CVSS
	for _, m := range cve.Containers.CNA.Metrics {
		if m.CVSSv31 != nil {
			v.CVSSv3Score = m.CVSSv31.BaseScore
			v.CVSSv3Vector = m.CVSSv31.VectorString
		}
		if m.CVSSv40 != nil {
			v.CVSSv4Score = m.CVSSv40.BaseScore
			v.CVSSv4Vector = m.CVSSv40.VectorString
		}
	}

	// CWE IDs
	var cwes []string
	for _, pt := range cve.Containers.CNA.ProblemTypes {
		for _, d := range pt.Descriptions {
			if d.CWEID != "" {
				cwes = append(cwes, d.CWEID)
			}
		}
	}
	v.CWEIDs = strings.Join(cwes, ",")

	// References
	if len(cve.Containers.CNA.References) > 0 {
		var refs []string
		for _, r := range cve.Containers.CNA.References {
			refs = append(refs, r.URL)
		}
		if b, err := json.Marshal(refs); err == nil {
			v.References = string(b)
		}
	}

	// ADP enrichment (CISA) — prefer ADP scores over CNA
	for _, adp := range cve.Containers.ADP {
		for _, m := range adp.Metrics {
			if m.CVSSv31 != nil && m.CVSSv31.BaseScore > 0 {
				v.CVSSv3Score = m.CVSSv31.BaseScore
				v.CVSSv3Vector = m.CVSSv31.VectorString
			}
			if m.CVSSv40 != nil && m.CVSSv40.BaseScore > 0 {
				v.CVSSv4Score = m.CVSSv40.BaseScore
				v.CVSSv4Vector = m.CVSSv40.VectorString
			}
			// SSVC → exploit maturity mapping
			if m.Other != nil && m.Other.Type == "ssvc" {
				v.ExploitMaturity = extractSSVCExploitMaturity(m.Other.Content)
				if v.ExploitMaturity == "weaponized" || v.ExploitMaturity == "poc" {
					v.ExploitAvail = true
				}
			}
		}

		// CPE from ADP affected
		var cpes []string
		for _, a := range adp.Affected {
			cpes = append(cpes, a.CPEs...)
		}
		if len(cpes) > 0 {
			if b, err := json.Marshal(cpes); err == nil {
				v.AffectedPkgs = string(b)
			}
		}
	}

	return &v, nil
}

// extractSSVCExploitMaturity maps SSVC Exploitation values to our maturity levels.
func extractSSVCExploitMaturity(data json.RawMessage) string {
	var ssvc vrSSVCContent
	if err := json.Unmarshal(data, &ssvc); err != nil {
		return ""
	}

	for _, opt := range ssvc.Options {
		if val, ok := opt["Exploitation"]; ok {
			switch strings.ToLower(val) {
			case "active":
				return "weaponized"
			case "poc":
				return "poc"
			case "none":
				return "none"
			}
		}
	}
	return ""
}

// FetchVulnrichment loads Vulnrichment CVE data from local files.
// Use --file for a single CVE JSON, or --dir for a directory of CVE files.
func FetchVulnrichment(filePath, dirPath string) ([]model.Vulnerability, string, error) {
	if filePath != "" {
		data, err := os.ReadFile(filePath)
		if err != nil {
			return nil, "", fmt.Errorf("reading vulnrichment file: %w", err)
		}
		v, err := ParseVulnrichmentCVE(data)
		if err != nil {
			return nil, "", err
		}
		if v != nil {
			return []model.Vulnerability{*v}, filePath, nil
		}
		return nil, filePath, nil
	}

	if dirPath != "" {
		var vulns []model.Vulnerability
		err := filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil // skip errors
			}
			if info.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".json") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil // skip unreadable files
			}
			v, err := ParseVulnrichmentCVE(data)
			if err != nil {
				return nil // skip invalid files
			}
			if v != nil {
				vulns = append(vulns, *v)
			}
			return nil
		})
		if err != nil {
			return nil, "", fmt.Errorf("walking vulnrichment dir: %w", err)
		}
		return vulns, dirPath, nil
	}

	return nil, "", fmt.Errorf("vulnrichment requires --file or --dir")
}
