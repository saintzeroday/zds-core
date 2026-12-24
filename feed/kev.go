package feed

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"

	"github.com/saintzeroday/zds-core/model"
)

const kevURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type kevCatalog struct {
	CatalogVersion  string          `json:"catalogVersion"`
	Vulnerabilities []kevEntry      `json:"vulnerabilities"`
}

type kevEntry struct {
	CVEID            string `json:"cveID"`
	VendorProject    string `json:"vendorProject"`
	Product          string `json:"product"`
	VulnName         string `json:"vulnerabilityName"`
	DateAdded        string `json:"dateAdded"`
	ShortDescription string `json:"shortDescription"`
	DueDate          string `json:"dueDate"`
	RansomwareUse    string `json:"knownRansomwareCampaignUse"`
}

// ParseKEVCatalog parses the CISA KEV JSON catalog into vulnerability records.
func ParseKEVCatalog(data []byte) ([]model.Vulnerability, error) {
	var cat kevCatalog
	if err := json.Unmarshal(data, &cat); err != nil {
		return nil, fmt.Errorf("parsing kev catalog: %w", err)
	}

	vulns := make([]model.Vulnerability, 0, len(cat.Vulnerabilities))
	for _, e := range cat.Vulnerabilities {
		if e.CVEID == "" {
			continue
		}
		v := model.Vulnerability{
			CVEID:           e.CVEID,
			Title:           e.VulnName,
			Description:     e.ShortDescription,
			InKEV:           true,
			KEVDateAdded:    e.DateAdded,
			KEVDueDate:      e.DueDate,
			ExploitAvail:    true,
			ExploitMaturity: "weaponized",
			Source:          "kev",
			SourceURL:       kevURL,
		}
		vulns = append(vulns, v)
	}
	return vulns, nil
}

// FetchKEV retrieves the KEV catalog from a local file or the CISA URL.
// Returns parsed vulnerabilities and a source description.
func FetchKEV(filePath string) ([]model.Vulnerability, string, error) {
	var data []byte
	var source string

	if filePath != "" {
		b, err := os.ReadFile(filePath)
		if err != nil {
			return nil, "", fmt.Errorf("reading kev file: %w", err)
		}
		data = b
		source = filePath
	} else {
		resp, err := feedClient.Get(kevURL)
		if err != nil {
			return nil, "", fmt.Errorf("fetching kev catalog: %w", err)
		}
		defer resp.Body.Close()

		if isRedirect(resp.StatusCode) {
			return nil, "", redirectError("kev catalog", resp)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("kev catalog returned status %d", resp.StatusCode)
		}

		b, err := readFeedBody(resp.Body, "kev")
		if err != nil {
			return nil, "", err
		}
		data = b
		source = kevURL
	}

	vulns, err := ParseKEVCatalog(data)
	if err != nil {
		return nil, "", err
	}
	return vulns, source, nil
}
