// csaf.go generates CSAF 2.0 (Common Security Advisory Framework) VEX documents.
//
// CSAF/VEX (Vulnerability Exploitability eXchange) documents communicate which
// vulnerabilities affect which products and their remediation status. This is
// used for vendor advisories and automated vulnerability management.
//
// Each vulnerability with a CVE ID from the ZDS database is mapped to a CSAF
// vulnerability entry with CVSS scores, affected products, and remediation details.
package export

import (
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// CSAF 2.0 structures. Field semantics follow the CSAF/VEX schema; only the
// top-level and non-obvious types carry godoc.

// CSAFDocument is the root CSAF 2.0 VEX document (csaf_vex category).
type CSAFDocument struct {
	Document        CSAFDocMeta         `json:"document"`
	ProductTree     CSAFProductTree     `json:"product_tree"`
	Vulnerabilities []CSAFVulnerability `json:"vulnerabilities"`
}

// CSAFDocMeta carries the advisory's document-level metadata and tracking.
type CSAFDocMeta struct {
	Category    string        `json:"category"`
	CSAFVersion string        `json:"csaf_version"`
	Publisher   CSAFPublisher `json:"publisher"`
	Title       string        `json:"title"`
	Tracking    CSAFTracking  `json:"tracking"`
}

// CSAFPublisher identifies the organization issuing the advisory.
type CSAFPublisher struct {
	Category  string `json:"category"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

// CSAFTracking records the advisory's ID, version, status, and revision history.
type CSAFTracking struct {
	CurrentReleaseDate string         `json:"current_release_date"`
	ID                 string         `json:"id"`
	InitialReleaseDate string         `json:"initial_release_date"`
	RevisionHistory    []CSAFRevision `json:"revision_history"`
	Status             string         `json:"status"`
	Version            string         `json:"version"`
}

// CSAFRevision is a single entry in the advisory's revision history.
type CSAFRevision struct {
	Date    string `json:"date"`
	Number  string `json:"number"`
	Summary string `json:"summary"`
}

// CSAFProductTree holds the branches describing affected products (ZDS assets).
type CSAFProductTree struct {
	Branches []CSAFBranch `json:"branches"`
}

// CSAFBranch is a node in the product tree, optionally naming a concrete product.
type CSAFBranch struct {
	Category string       `json:"category"`
	Name     string       `json:"name"`
	Product  *CSAFProduct `json:"product,omitempty"`
}

// CSAFProduct is a referenceable product with a stable product ID.
type CSAFProduct struct {
	ProductID string `json:"product_id"`
	Name      string `json:"name"`
}

// CSAFVulnerability is one CVE entry with its scores, threats, and affected products.
type CSAFVulnerability struct {
	CVE           string            `json:"cve"`
	Title         string            `json:"title,omitempty"`
	Notes         []CSAFNote        `json:"notes,omitempty"`
	Scores        []CSAFScore       `json:"scores,omitempty"`
	Threats       []CSAFThreat      `json:"threats,omitempty"`
	ProductStatus CSAFProductStatus `json:"product_status"`
}

// CSAFNote is a free-text note attached to a vulnerability.
type CSAFNote struct {
	Category string `json:"category"`
	Text     string `json:"text"`
}

// CSAFScore ties a CVSS score to the products it applies to.
type CSAFScore struct {
	Products []string  `json:"products"`
	CVSSV3   *CSAFCVSS `json:"cvss_v3,omitempty"`
}

// CSAFCVSS is a CVSS v3 base score and vector.
type CSAFCVSS struct {
	Version      string  `json:"version"`
	BaseScore    float64 `json:"baseScore"`
	VectorString string  `json:"vectorString"`
}

// CSAFThreat describes a threat (e.g. exploit status) for a vulnerability.
type CSAFThreat struct {
	Category string `json:"category"`
	Details  string `json:"details"`
}

// CSAFProductStatus lists which products are known to be affected.
type CSAFProductStatus struct {
	KnownAffected []string `json:"known_affected,omitempty"`
}

// FindingWithAsset pairs a finding with its asset context for CSAF generation.
type FindingWithAsset struct {
	Finding model.Finding
	AssetIP string
}

// GenerateCSAF builds a CSAF 2.0 VEX document from vulnerabilities and findings.
func GenerateCSAF(vulns []model.Vulnerability, findings []FindingWithAsset, assets map[int64]AssetInfo) *CSAFDocument {
	now := time.Now().UTC().Format(time.RFC3339)
	docID := fmt.Sprintf("ZDS-%s", time.Now().Format("20060102-150405"))

	doc := &CSAFDocument{
		Document: CSAFDocMeta{
			Category:    "csaf_vex",
			CSAFVersion: "2.0",
			Publisher: CSAFPublisher{
				Category:  "user",
				Name:      "Zero Day Security",
				Namespace: "https://zerodaysecurity.com",
			},
			Title: "ZDS Core Vulnerability Report",
			Tracking: CSAFTracking{
				CurrentReleaseDate: now,
				ID:                 docID,
				InitialReleaseDate: now,
				RevisionHistory: []CSAFRevision{
					{Date: now, Number: "1", Summary: "Initial export"},
				},
				Status:  "final",
				Version: "1",
			},
		},
	}

	// Build product tree from assets
	assetProductIDs := make(map[int64]string)
	for id, asset := range assets {
		productID := fmt.Sprintf("asset-%d", id)
		assetProductIDs[id] = productID

		name := asset.IPAddress
		if asset.Hostname != "" {
			name = fmt.Sprintf("%s (%s)", asset.IPAddress, asset.Hostname)
		}

		doc.ProductTree.Branches = append(doc.ProductTree.Branches, CSAFBranch{
			Category: "product_name",
			Name:     name,
			Product: &CSAFProduct{
				ProductID: productID,
				Name:      asset.IPAddress,
			},
		})
	}

	// Build finding→asset mapping by CVE
	cveFindingAssets := make(map[string][]string) // cve_id → []product_id
	for _, fa := range findings {
		if fa.Finding.CVEID == "" {
			continue
		}
		productID, ok := assetProductIDs[fa.Finding.AssetID]
		if !ok {
			continue
		}
		// Deduplicate
		existing := cveFindingAssets[fa.Finding.CVEID]
		found := false
		for _, p := range existing {
			if p == productID {
				found = true
				break
			}
		}
		if !found {
			cveFindingAssets[fa.Finding.CVEID] = append(existing, productID)
		}
	}

	// Build vulnerability entries
	for _, v := range vulns {
		vuln := CSAFVulnerability{
			CVE:   v.CVEID,
			Title: v.Title,
		}

		if v.Description != "" {
			vuln.Notes = append(vuln.Notes, CSAFNote{
				Category: "description",
				Text:     v.Description,
			})
		}

		// Affected products
		affectedProducts := cveFindingAssets[v.CVEID]
		vuln.ProductStatus = CSAFProductStatus{
			KnownAffected: affectedProducts,
		}

		// CVSS scores
		if v.CVSSv3Score > 0 && len(affectedProducts) > 0 {
			vuln.Scores = append(vuln.Scores, CSAFScore{
				Products: affectedProducts,
				CVSSV3: &CSAFCVSS{
					Version:      "3.1",
					BaseScore:    v.CVSSv3Score,
					VectorString: v.CVSSv3Vector,
				},
			})
		}

		// Threats
		if v.InKEV {
			vuln.Threats = append(vuln.Threats, CSAFThreat{
				Category: "exploit_status",
				Details:  "Listed in CISA KEV catalog",
			})
		}
		if v.ExploitMaturity != "" && v.ExploitMaturity != "none" {
			vuln.Threats = append(vuln.Threats, CSAFThreat{
				Category: "exploit_status",
				Details:  fmt.Sprintf("Exploit maturity: %s", v.ExploitMaturity),
			})
		}
		if v.EPSSScore > 0 {
			vuln.Threats = append(vuln.Threats, CSAFThreat{
				Category: "impact",
				Details:  fmt.Sprintf("EPSS score: %.5f (percentile: %.2f)", v.EPSSScore, v.EPSSPercentile),
			})
		}

		doc.Vulnerabilities = append(doc.Vulnerabilities, vuln)
	}

	return doc
}
