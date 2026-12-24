package feed

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

const osvBaseURL = "https://api.osv.dev/v1/vulns/"

// OSV response structures
type osvResponse struct {
	Vulns []osvVuln `json:"vulns"`
}

type osvVuln struct {
	ID        string         `json:"id"`
	Summary   string         `json:"summary"`
	Details   string         `json:"details"`
	Aliases   []string       `json:"aliases"`
	Modified  string         `json:"modified"`
	Published string         `json:"published"`
	References []osvRef      `json:"references"`
	Affected  []osvAffected  `json:"affected"`
	Severity  []osvSeverity  `json:"severity"`
}

type osvRef struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type osvAffected struct {
	Package osvPackage  `json:"package"`
	Ranges  []osvRange  `json:"ranges"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvRange struct {
	Type   string      `json:"type"`
	Events []osvEvent  `json:"events"`
}

type osvEvent struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// ParseOSVVuln parses a single OSV vulnerability JSON.
func ParseOSVVuln(data []byte) (*model.Vulnerability, error) {
	var osv osvVuln
	if err := json.Unmarshal(data, &osv); err != nil {
		return nil, fmt.Errorf("parsing osv vuln: %w", err)
	}

	v := mapOSVVuln(osv)
	if v.CVEID == "" {
		return nil, nil // no CVE alias
	}
	return &v, nil
}

// ParseOSVBatch parses an OSV batch response containing multiple vulns.
func ParseOSVBatch(data []byte) ([]model.Vulnerability, error) {
	var resp osvResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing osv batch: %w", err)
	}

	var vulns []model.Vulnerability
	for _, osv := range resp.Vulns {
		v := mapOSVVuln(osv)
		if v.CVEID == "" {
			continue // skip vulns without CVE alias
		}
		vulns = append(vulns, v)
	}
	return vulns, nil
}

func mapOSVVuln(osv osvVuln) model.Vulnerability {
	v := model.Vulnerability{
		Title:       osv.Summary,
		Description: osv.Details,
		Source:      "osv",
		SourceURL:   osvBaseURL + osv.ID,
	}

	// Determine the CVE id. When OSV is queried by CVE, the record's own ID is
	// the CVE and the GHSA is the alias; when queried by GHSA it's the reverse.
	// Check both so a CVE-keyed lookup isn't silently dropped.
	if strings.HasPrefix(osv.ID, "CVE-") {
		v.CVEID = osv.ID
	} else {
		for _, alias := range osv.Aliases {
			if strings.HasPrefix(alias, "CVE-") {
				v.CVEID = alias
				break
			}
		}
	}

	// Published date
	if osv.Published != "" {
		if t, err := time.Parse(time.RFC3339, osv.Published); err == nil {
			v.PublishedAt = t
		}
	}

	// CVSS from severity
	for _, sev := range osv.Severity {
		if sev.Type == "CVSS_V3" && sev.Score != "" {
			v.CVSSv3Vector = sev.Score
			v.CVSSv3Score = extractCVSSScore(sev.Score)
		}
	}

	// References
	if len(osv.References) > 0 {
		var refs []string
		for _, r := range osv.References {
			refs = append(refs, r.URL)
		}
		if b, err := json.Marshal(refs); err == nil {
			v.References = string(b)
		}
	}

	// Affected packages as JSON
	if len(osv.Affected) > 0 {
		var pkgs []string
		for _, a := range osv.Affected {
			pkg := fmt.Sprintf("pkg:%s/%s", strings.ToLower(a.Package.Ecosystem), a.Package.Name)
			pkgs = append(pkgs, pkg)
		}
		if b, err := json.Marshal(pkgs); err == nil {
			v.AffectedPkgs = string(b)
		}
	}

	return v
}

// extractCVSSScore extracts the numeric base score from a CVSS vector string.
// This is a rough approximation; for exact scores, use the NVD data.
func extractCVSSScore(vector string) float64 {
	// CVSS vectors don't embed the score directly.
	// Return 0 and let NVD fill in the actual score.
	_ = vector
	return 0
}

// FetchOSV retrieves vulnerability data from a local file or the OSV API.
func FetchOSV(filePath, cveID string) ([]model.Vulnerability, string, error) {
	if filePath != "" {
		data, err := os.ReadFile(filePath)
		if err != nil {
			return nil, "", fmt.Errorf("reading osv file: %w", err)
		}

		// Try batch format first
		vulns, err := ParseOSVBatch(data)
		if err == nil && len(vulns) > 0 {
			return vulns, filePath, nil
		}

		// Try single vuln
		v, err := ParseOSVVuln(data)
		if err != nil {
			return nil, "", err
		}
		if v != nil {
			return []model.Vulnerability{*v}, filePath, nil
		}
		return nil, filePath, nil
	}

	if cveID == "" {
		return nil, "", fmt.Errorf("osv requires --cve or --file")
	}

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(osvBaseURL + cveID)
	if err != nil {
		return nil, "", fmt.Errorf("fetching osv data: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, osvBaseURL + cveID, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("osv api returned status %d", resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", fmt.Errorf("reading osv response: %w", err)
	}

	v, err := ParseOSVVuln(data)
	if err != nil {
		return nil, "", err
	}
	if v != nil {
		return []model.Vulnerability{*v}, osvBaseURL + cveID, nil
	}
	return nil, osvBaseURL + cveID, nil
}
