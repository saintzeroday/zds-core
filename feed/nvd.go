package feed

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

const nvdBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// Local ingestion budgets, independent of upstream service limits. A sync that
// exceeds them fails without returning a partial dataset; narrow its date range.
const (
	maxNVDSyncRecords = 100_000
	maxNVDSyncPages   = 1_000
	maxNVDSyncBytes   = 128 << 20
	nvdSyncTimeout    = 15 * time.Minute
)

// NVD API response structures
type nvdResponse struct {
	ResultsPerPage  int       `json:"resultsPerPage"`
	StartIndex      int       `json:"startIndex"`
	TotalResults    int       `json:"totalResults"`
	Vulnerabilities []nvdItem `json:"vulnerabilities"`
}

type nvdItem struct {
	CVE nvdCVE `json:"cve"`
}

type nvdCVE struct {
	ID             string          `json:"id"`
	Published      string          `json:"published"`
	LastModified   string          `json:"lastModified"`
	Descriptions   []nvdLangString `json:"descriptions"`
	Metrics        nvdMetrics      `json:"metrics"`
	Weaknesses     []nvdWeakness   `json:"weaknesses"`
	Configurations []nvdConfig     `json:"configurations"`
	References     []nvdReference  `json:"references"`
}

type nvdLangString struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdMetrics struct {
	V31 []nvdCVSSMetric `json:"cvssMetricV31"`
	V40 []nvdCVSSMetric `json:"cvssMetricV40"`
}

type nvdCVSSMetric struct {
	Source   string      `json:"source"`
	Type     string      `json:"type"`
	CVSSData nvdCVSSData `json:"cvssData"`
}

type nvdCVSSData struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
}

type nvdWeakness struct {
	Source      string          `json:"source"`
	Type        string          `json:"type"`
	Description []nvdLangString `json:"description"`
}

type nvdConfig struct {
	Nodes []nvdNode `json:"nodes"`
}

type nvdNode struct {
	Operator string        `json:"operator"`
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
}

type nvdCPEMatch struct {
	Vulnerable bool   `json:"vulnerable"`
	Criteria   string `json:"criteria"`
}

type nvdReference struct {
	URL string `json:"url"`
}

// ParseNVDResponse parses an NVD API JSON response into vulnerability records.
func ParseNVDResponse(data []byte) ([]model.Vulnerability, error) {
	if len(data) > maxFeedBodyBytes {
		return nil, fmt.Errorf("nvd data exceeds byte budget")
	}
	var resp nvdResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing nvd response: %w", err)
	}

	if len(resp.Vulnerabilities) > maxNVDSyncRecords {
		return nil, fmt.Errorf("nvd record budget exceeded")
	}
	vulns := make([]model.Vulnerability, 0, len(resp.Vulnerabilities))
	for _, item := range resp.Vulnerabilities {
		v := mapNVDCVE(item.CVE)
		vulns = append(vulns, v)
	}
	return vulns, nil
}

func mapNVDCVE(cve nvdCVE) model.Vulnerability {
	v := model.Vulnerability{
		CVEID:     cve.ID,
		Source:    "nvd",
		SourceURL: nvdBaseURL + "?cveId=" + cve.ID,
	}

	// Description (English)
	for _, d := range cve.Descriptions {
		if d.Lang == "en" {
			v.Description = d.Value
			break
		}
	}

	// Published date
	if cve.Published != "" {
		if t, err := time.Parse("2006-01-02T15:04:05.000", cve.Published); err == nil {
			v.PublishedAt = t
		} else if t, err := time.Parse("2006-01-02T15:04:05", cve.Published); err == nil {
			v.PublishedAt = t
		}
	}

	// CVSS v3.1
	for _, m := range cve.Metrics.V31 {
		if m.Type == "Primary" || len(cve.Metrics.V31) == 1 {
			v.CVSSv3Score = m.CVSSData.BaseScore
			v.CVSSv3Vector = m.CVSSData.VectorString
			break
		}
	}

	// CVSS v4.0
	for _, m := range cve.Metrics.V40 {
		if m.Type == "Primary" || len(cve.Metrics.V40) == 1 {
			v.CVSSv4Score = m.CVSSData.BaseScore
			v.CVSSv4Vector = m.CVSSData.VectorString
			break
		}
	}

	// CWE IDs
	var cwes []string
	for _, w := range cve.Weaknesses {
		for _, d := range w.Description {
			if d.Lang == "en" && strings.HasPrefix(d.Value, "CWE-") {
				cwes = append(cwes, d.Value)
			}
		}
	}
	v.CWEIDs = strings.Join(cwes, ",")

	// Title = first line of description or CVE ID
	if v.Description != "" {
		v.Title = v.Description
		if len(v.Title) > 120 {
			v.Title = v.Title[:117] + "..."
		}
	} else {
		v.Title = cve.ID
	}

	// References as JSON array
	if len(cve.References) > 0 {
		var refs []string
		for _, r := range cve.References {
			refs = append(refs, r.URL)
		}
		if b, err := json.Marshal(refs); err == nil {
			v.References = string(b)
		}
	}

	// Affected packages from CPE matches
	var cpes []string
	for _, cfg := range cve.Configurations {
		for _, node := range cfg.Nodes {
			for _, match := range node.CPEMatch {
				if match.Vulnerable {
					cpes = append(cpes, match.Criteria)
				}
			}
		}
	}
	if len(cpes) > 0 {
		if b, err := json.Marshal(cpes); err == nil {
			v.AffectedPkgs = string(b)
		}
	}

	return v
}

// FetchNVD retrieves vulnerability data from a local file or the NVD API.
// Modes: filePath (offline), cveID (single lookup), or days (recent modified).
func FetchNVD(filePath, cveID, apiKey string, days int) ([]model.Vulnerability, string, error) {
	return FetchNVDContext(context.Background(), filePath, cveID, apiKey, days)
}

// FetchNVDContext allows callers to cancel requests and inter-page rate waits.
// Remote syncs also have a whole-operation deadline, not just a per-page timeout.
func FetchNVDContext(ctx context.Context, filePath, cveID, apiKey string, days int) ([]model.Vulnerability, string, error) {
	ctx, cancel := context.WithTimeout(ctx, nvdSyncTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if filePath != "" {
		data, err := readFeedFile(filePath)
		if err != nil {
			return nil, "", fmt.Errorf("reading nvd file: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		vulns, err := ParseNVDResponse(data)
		if err != nil {
			return nil, "", err
		}
		return vulns, filePath, nil
	}
	interval := 6 * time.Second
	if apiKey != "" {
		interval = 600 * time.Millisecond
	}
	// Construct the time window once: every page must describe the same query.
	return fetchNVDPages(ctx, buildNVDURL(cveID, apiKey, days, 0), apiKey, interval)
}

func fetchNVDPages(ctx context.Context, queryURL, apiKey string, interval time.Duration) ([]model.Vulnerability, string, error) {
	endpoint, err := url.Parse(queryURL)
	if err != nil {
		return nil, "", fmt.Errorf("invalid nvd query: %w", err)
	}
	var allVulns []model.Vulnerability
	startIndex, totalBytes := 0, 0
	for page := 0; page < maxNVDSyncPages; page++ {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		query := endpoint.Query()
		query.Set("startIndex", strconv.Itoa(startIndex))
		endpoint.RawQuery = query.Encode()
		data, err := nvdGetContext(ctx, endpoint.String(), apiKey)
		if err != nil {
			return nil, "", err
		}
		totalBytes += len(data)
		if totalBytes > maxNVDSyncBytes {
			return nil, "", fmt.Errorf("nvd sync byte budget exceeded")
		}
		var payload struct {
			ResultsPerPage  *int       `json:"resultsPerPage"`
			StartIndex      *int       `json:"startIndex"`
			TotalResults    *int       `json:"totalResults"`
			Vulnerabilities *[]nvdItem `json:"vulnerabilities"`
		}
		if err := json.Unmarshal(data, &payload); err != nil {
			return nil, "", fmt.Errorf("parsing nvd response: %w", err)
		}
		if payload.ResultsPerPage == nil || payload.StartIndex == nil || payload.TotalResults == nil || payload.Vulnerabilities == nil {
			return nil, "", fmt.Errorf("nvd response missing pagination or vulnerability data")
		}
		resp := nvdResponse{ResultsPerPage: *payload.ResultsPerPage, StartIndex: *payload.StartIndex, TotalResults: *payload.TotalResults, Vulnerabilities: *payload.Vulnerabilities}
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		count := len(resp.Vulnerabilities)
		if resp.StartIndex != startIndex || resp.TotalResults < startIndex || resp.ResultsPerPage < 0 {
			return nil, "", fmt.Errorf("invalid nvd pagination metadata")
		}
		if resp.TotalResults > maxNVDSyncRecords || count > maxNVDSyncRecords-len(allVulns) {
			return nil, "", fmt.Errorf("nvd sync record budget exceeded; narrow the date range")
		}
		remaining := resp.TotalResults - startIndex
		expected := min(resp.ResultsPerPage, remaining)
		if count != expected || (remaining > 0 && count == 0) {
			return nil, "", fmt.Errorf("nvd pagination did not return a complete advancing page")
		}
		for _, item := range resp.Vulnerabilities {
			allVulns = append(allVulns, mapNVDCVE(item.CVE))
		}
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		startIndex += count
		if startIndex == resp.TotalResults {
			return allVulns, nvdBaseURL, nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, "", ctx.Err()
		case <-timer.C:
		}
	}
	return nil, "", fmt.Errorf("nvd sync page budget exceeded; narrow the date range")
}

func buildNVDURL(cveID, apiKey string, days, startIndex int) string {
	query := url.Values{}
	if cveID != "" {
		query.Set("cveId", cveID)
	} else {
		if days <= 0 {
			days = 7
		}
		end := time.Now().UTC()
		start := end.AddDate(0, 0, -days)
		query.Set("lastModStartDate", start.Format("2006-01-02T15:04:05.000"))
		query.Set("lastModEndDate", end.Format("2006-01-02T15:04:05.000"))
	}
	if startIndex > 0 {
		query.Set("startIndex", strconv.Itoa(startIndex))
	}
	return nvdBaseURL + "?" + query.Encode()
}

func nvdGet(url, apiKey string) ([]byte, error) {
	return nvdGetContext(context.Background(), url, apiKey)
}

func nvdGetContext(ctx context.Context, url, apiKey string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating nvd request: %w", err)
	}
	if apiKey != "" {
		req.Header.Set("apiKey", apiKey)
	}

	resp, err := feedClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching nvd data: %w", err)
	}
	defer resp.Body.Close()

	// The apiKey header is a custom header, so Go would copy it across a
	// cross-host redirect. feedClient refuses to follow, and a redirect is an
	// error rather than feed content.
	if isRedirect(resp.StatusCode) {
		return nil, redirectError("nvd api", resp)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nvd api returned status %d", resp.StatusCode)
	}

	return readFeedBody(resp.Body, "nvd")
}
