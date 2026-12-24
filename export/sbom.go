// sbom.go generates CycloneDX 1.4 Software Bill of Materials (SBOM) documents.
//
// The SBOM lists all software components discovered on scanned assets, including
// name, version, vendor, CPE 2.3 identifiers, and package URLs (purl). This
// enables supply chain risk analysis and vulnerability correlation.
//
// Each software entry from the ZDS database maps to a CycloneDX component.
// Components are typed as "library" by default (the most common CycloneDX type
// for installed software).
package export

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// CycloneDX 1.4 SBOM structures. Only the root type carries godoc; the rest
// mirror the CycloneDX schema field-for-field.

// CycloneDXBOM is the root CycloneDX 1.4 bill-of-materials document.
type CycloneDXBOM struct {
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber"`
	Version      int            `json:"version"`
	Metadata     CDXMetadata    `json:"metadata"`
	Components   []CDXComponent `json:"components"`
}

// CDXMetadata holds BOM-level metadata such as timestamp and generating tools.
type CDXMetadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     []CDXTool `json:"tools"`
}

// CDXTool identifies the tool that produced the BOM (ZDS Core).
type CDXTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// CDXComponent is one piece of installed software with its CPE and purl identifiers.
type CDXComponent struct {
	Type       string        `json:"type"`
	BOMRef     string        `json:"bom-ref"`
	Name       string        `json:"name"`
	Version    string        `json:"version"`
	CPE        string        `json:"cpe,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Properties []CDXProperty `json:"properties,omitempty"`
}

// CDXProperty is a name/value pair attached to a component for extra context.
type CDXProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// AssetInfo provides minimal asset context for SBOM generation.
type AssetInfo struct {
	ID        int64
	IPAddress string
	Hostname  string
	Context   string
}

// GenerateSBOM builds a CycloneDX 1.4 BOM from software and asset data.
func GenerateSBOM(software []model.Software, assets map[int64]AssetInfo) *CycloneDXBOM {
	bom := &CycloneDXBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.4",
		SerialNumber: "urn:uuid:" + generateUUID(),
		Version:      1,
		Metadata: CDXMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []CDXTool{
				{Vendor: "Zero Day Security", Name: "zds-core", Version: "1.0.0"},
			},
		},
	}

	for _, sw := range software {
		comp := CDXComponent{
			Type:    softwareTypeToCDX(sw.SoftwareType),
			Name:    sw.Name,
			Version: sw.Version,
		}

		// BOM ref — use PURL if available, else construct one
		if sw.PURL != "" {
			comp.BOMRef = sw.PURL
			comp.PURL = sw.PURL
		} else {
			comp.BOMRef = fmt.Sprintf("sw-%d", sw.ID)
		}

		if sw.CPE23 != "" {
			comp.CPE = sw.CPE23
		}

		// Add ZDS properties
		var props []CDXProperty
		if asset, ok := assets[sw.AssetID]; ok {
			props = append(props, CDXProperty{Name: "zds:asset-ip", Value: asset.IPAddress})
			if asset.Hostname != "" {
				props = append(props, CDXProperty{Name: "zds:asset-hostname", Value: asset.Hostname})
			}
			props = append(props, CDXProperty{Name: "zds:context", Value: asset.Context})
		}
		if sw.Vendor != "" {
			props = append(props, CDXProperty{Name: "zds:vendor", Value: sw.Vendor})
		}
		if sw.EOLDate != "" {
			props = append(props, CDXProperty{Name: "zds:eol-date", Value: sw.EOLDate})
		}
		if sw.Source != "" {
			props = append(props, CDXProperty{Name: "zds:source", Value: sw.Source})
		}
		comp.Properties = props
		bom.Components = append(bom.Components, comp)
	}

	return bom
}

func softwareTypeToCDX(swType string) string {
	switch swType {
	case "os":
		return "operating-system"
	case "library":
		return "library"
	case "firmware":
		return "firmware"
	case "driver":
		return "device-driver"
	default:
		return "application"
	}
}

func generateUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 1
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
