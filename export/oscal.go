// Package export turns ZDS scan data into standards-compliant interchange
// documents for compliance, supply chain, and vendor advisory workflows:
//
//   - OSCAL 1.1.2 (oscal.go): SSP, Assessment Results, POA&M — GenerateOSCAL.
//   - CSAF 2.0 VEX (csaf.go): vendor advisories — GenerateCSAF. Only findings
//     carrying a cve_id produce affected-product entries; CVE-less findings are
//     silently skipped, so a finding must be correlated to a vuln to appear.
//   - CycloneDX 1.4 SBOM (sbom.go): software inventory — GenerateSBOM.
//   - Shadow Builder audit report (shadowbuilder.go): client-facing deliverable —
//     GenerateShadowBuilderReport.
//
// All generators are pure transforms: they take loaded model structs (findings,
// assets, vulns, software, controls) and return document structs ready for JSON/
// Markdown marshaling — no DB or network access here. ComplianceControl is the
// neutral input the OSCAL path consumes; grc.AIControls/SCuBAControls feed it.
// UUIDs/serials use crypto/rand for spec compliance.
//
// Where to look if it breaks: the per-format file named for the standard.
//
// oscal.go generates OSCAL 1.1.2 compliance documents from ZDS scan data.
//
// OSCAL (Open Security Controls Assessment Language) is a NIST standard for
// machine-readable security assessment data. ZDS Core generates three document types:
//
//   - SSP (System Security Plan): describes the system, its components (assets),
//     and how each security control is implemented. Maps ZDS assets to OSCAL
//     components with properties for IP, hostname, OS, criticality.
//
//   - AR (Assessment Results): records what was observed during scanning. Each
//     ZDS finding becomes an OSCAL observation with severity, scanner, CVE, CVSS,
//     EPSS, and KEV metadata. Control assessment results map to OSCAL findings.
//
//   - POA&M (Plan of Action and Milestones): lists remediation items for open
//     critical/high findings and failed/partial controls. Includes due dates
//     and assignee information when available.
//
// Framework support: NIST SP 800-171 Rev 2 and CMMC Level 2 (both reference the
// same OSCAL catalog since CMMC L2 maps 1:1 to NIST 800-171).
//
// UUIDs are generated with crypto/rand for OSCAL spec compliance.
package export

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// OSCAL 1.1.2 structures for SSP, Assessment Results, and POA&M generation.

// OSCALDocument is the top-level OSCAL envelope.
type OSCALDocument struct {
	SSP               *OSCALSSP               `json:"system-security-plan,omitempty"`
	AssessmentResults *OSCALAssessmentResults `json:"assessment-results,omitempty"`
	POAM              *OSCALPOAM              `json:"plan-of-action-and-milestones,omitempty"`
}

// OSCALSSP represents an OSCAL System Security Plan.
type OSCALSSP struct {
	UUID                  string                     `json:"uuid"`
	Metadata              OSCALMetadata              `json:"metadata"`
	ImportProfile         OSCALImportProfile         `json:"import-profile"`
	SystemCharacteristics OSCALSystemCharacteristics `json:"system-characteristics"`
	SystemImplementation  OSCALSystemImplementation  `json:"system-implementation"`
	ControlImplementation OSCALControlImplementation `json:"control-implementation"`
}

// OSCALAssessmentResults represents OSCAL Assessment Results.
type OSCALAssessmentResults struct {
	UUID     string        `json:"uuid"`
	Metadata OSCALMetadata `json:"metadata"`
	ImportAP OSCALImportAP `json:"import-ap"`
	Results  []OSCALResult `json:"results"`
}

// OSCALPOAM represents an OSCAL Plan of Action and Milestones.
type OSCALPOAM struct {
	UUID      string          `json:"uuid"`
	Metadata  OSCALMetadata   `json:"metadata"`
	ImportSSP *OSCALImportSSP `json:"import-ssp,omitempty"`
	POAMItems []OSCALPOAMItem `json:"poam-items"`
}

// OSCALMetadata holds document-level metadata shared by SSP, AR, and POA&M.
type OSCALMetadata struct {
	Title        string       `json:"title"`
	LastModified string       `json:"last-modified"`
	Version      string       `json:"version"`
	OSCALVersion string       `json:"oscal-version"`
	Roles        []OSCALRole  `json:"roles,omitempty"`
	Parties      []OSCALParty `json:"parties,omitempty"`
}

// OSCALRole defines a responsible role referenced by parties.
type OSCALRole struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// OSCALParty is an organization or person referenced in the document.
type OSCALParty struct {
	UUID string `json:"uuid"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// OSCALImportProfile references the control baseline profile the SSP implements.
type OSCALImportProfile struct {
	Href string `json:"href"`
}

// OSCALImportAP references the assessment plan the results derive from.
type OSCALImportAP struct {
	Href string `json:"href"`
}

// OSCALImportSSP references the SSP a POA&M is tied to.
type OSCALImportSSP struct {
	Href string `json:"href"`
}

// OSCALSystemCharacteristics describes the system being secured: name, sensitivity, and impact.
type OSCALSystemCharacteristics struct {
	SystemIDs                []OSCALSystemID          `json:"system-ids"`
	SystemName               string                   `json:"system-name"`
	Description              string                   `json:"description"`
	SecuritySensitivityLevel string                   `json:"security-sensitivity-level"`
	SystemInfo               OSCALSystemInfo          `json:"system-information"`
	SecurityImpactLevel      OSCALSecurityImpactLevel `json:"security-impact-level"`
	Status                   OSCALStatus              `json:"status"`
	AuthorizationBoundary    OSCALAuthBoundary        `json:"authorization-boundary"`
}

// OSCALSystemID is a system identifier with an optional identifier type.
type OSCALSystemID struct {
	IdentifierType string `json:"identifier-type,omitempty"`
	ID             string `json:"id"`
}

// OSCALSystemInfo groups the information types the system processes.
type OSCALSystemInfo struct {
	InformationTypes []OSCALInformationType `json:"information-types"`
}

// OSCALInformationType describes a category of data and its CIA impact ratings.
type OSCALInformationType struct {
	Title           string      `json:"title"`
	Description     string      `json:"description"`
	Confidentiality OSCALImpact `json:"confidentiality-impact"`
	Integrity       OSCALImpact `json:"integrity-impact"`
	Availability    OSCALImpact `json:"availability-impact"`
}

// OSCALImpact is a single confidentiality, integrity, or availability impact level.
type OSCALImpact struct {
	Base string `json:"base"`
}

// OSCALSecurityImpactLevel records the overall CIA security objectives for the system.
type OSCALSecurityImpactLevel struct {
	SecurityObjectiveConfidentiality string `json:"security-objective-confidentiality"`
	SecurityObjectiveIntegrity       string `json:"security-objective-integrity"`
	SecurityObjectiveAvailability    string `json:"security-objective-availability"`
}

// OSCALStatus is an operational/implementation state value.
type OSCALStatus struct {
	State string `json:"state"`
}

// OSCALAuthBoundary describes the system's authorization boundary.
type OSCALAuthBoundary struct {
	Description string `json:"description"`
}

// OSCALSystemImplementation lists the users and components that realize the system.
type OSCALSystemImplementation struct {
	Users      []OSCALUser      `json:"users"`
	Components []OSCALComponent `json:"components"`
}

// OSCALUser is a user role within the system implementation.
type OSCALUser struct {
	UUID  string `json:"uuid"`
	Title string `json:"title"`
}

// OSCALComponent maps a ZDS asset to an OSCAL system component.
type OSCALComponent struct {
	UUID        string      `json:"uuid"`
	Type        string      `json:"type"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Status      OSCALStatus `json:"status"`
	Props       []OSCALProp `json:"props,omitempty"`
}

// OSCALProp is a name/value property attached to components, observations, or findings.
type OSCALProp struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// OSCALControlImplementation groups how each required control is implemented.
type OSCALControlImplementation struct {
	Description             string                `json:"description"`
	ImplementedRequirements []OSCALImplementedReq `json:"implemented-requirements"`
}

// OSCALImplementedReq describes the implementation of one control requirement.
type OSCALImplementedReq struct {
	UUID       string           `json:"uuid"`
	ControlID  string           `json:"control-id"`
	Statements []OSCALStatement `json:"statements,omitempty"`
	Props      []OSCALProp      `json:"props,omitempty"`
}

// OSCALStatement is a narrative statement within an implemented requirement.
type OSCALStatement struct {
	StatementID string `json:"statement-id"`
	UUID        string `json:"uuid"`
	Description string `json:"description"`
}

// OSCALResult is one assessment result holding observations and findings.
type OSCALResult struct {
	UUID         string             `json:"uuid"`
	Title        string             `json:"title"`
	Description  string             `json:"description"`
	Start        string             `json:"start"`
	End          string             `json:"end"`
	Observations []OSCALObservation `json:"observations,omitempty"`
	Findings     []OSCALFinding     `json:"findings,omitempty"`
}

// OSCALObservation records something observed during assessment (a ZDS finding).
type OSCALObservation struct {
	UUID        string      `json:"uuid"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Methods     []string    `json:"methods"`
	Collected   string      `json:"collected"`
	Props       []OSCALProp `json:"props,omitempty"`
}

// OSCALFinding is an assessment finding against a control target.
type OSCALFinding struct {
	UUID        string      `json:"uuid"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Target      OSCALTarget `json:"target"`
	Props       []OSCALProp `json:"props,omitempty"`
}

// OSCALTarget identifies the control a finding applies to and its status.
type OSCALTarget struct {
	Type     string            `json:"type"`
	TargetID string            `json:"target-id"`
	Status   OSCALTargetStatus `json:"status"`
}

// OSCALTargetStatus is the satisfied/not-satisfied state of a finding target.
type OSCALTargetStatus struct {
	State string `json:"state"`
}

// OSCALPOAMItem is a single remediation entry in a POA&M.
type OSCALPOAMItem struct {
	UUID        string      `json:"uuid"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Props       []OSCALProp `json:"props,omitempty"`
}

// OSCALInput holds all data needed to generate OSCAL documents.
type OSCALInput struct {
	Framework  string // "nist-171" or "cmmc-l2"
	SystemName string
	TenantID   int64
	Assets     []model.Asset
	Findings   []model.Finding
	Vulns      []model.Vulnerability
	Controls   []ComplianceControl
	DocType    string // "ssp", "ar", "poam", or "" for all
}

// ComplianceControl holds a control assessment result for OSCAL mapping.
type ComplianceControl struct {
	ControlID    string
	CMMCPractice string
	Title        string
	Status       string // "pass", "fail", "partial", "not_assessed"
	Details      string
	Gaps         []string
}

// frameworkProfile maps framework names to OSCAL profile references.
var frameworkProfile = map[string]string{
	"nist-171": "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-171/rev2/json/NIST_SP-800-171_rev2_catalog.json",
	"cmmc-l2":  "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-171/rev2/json/NIST_SP-800-171_rev2_catalog.json",
}

// GenerateOSCAL builds OSCAL documents from ZDS scan data.
// When DocType is empty or "all", generates all three document types (SSP, AR, POA&M).
// When DocType is "ssp", "ar", or "poam", generates only that document.
func GenerateOSCAL(input OSCALInput) *OSCALDocument {
	doc := &OSCALDocument{}

	switch input.DocType {
	case "ssp":
		doc.SSP = generateSSP(input)
	case "ar":
		doc.AssessmentResults = generateAR(input)
	case "poam":
		doc.POAM = generatePOAM(input)
	default:
		doc.SSP = generateSSP(input)
		doc.AssessmentResults = generateAR(input)
		doc.POAM = generatePOAM(input)
	}

	return doc
}

func generateSSP(input OSCALInput) *OSCALSSP {
	now := time.Now().UTC().Format(time.RFC3339)
	profile, ok := frameworkProfile[input.Framework]
	if !ok {
		profile = frameworkProfile["nist-171"]
	}

	systemName := input.SystemName
	if systemName == "" {
		systemName = "ZDS-Monitored System"
	}

	ssp := &OSCALSSP{
		UUID:          oscalUUID(),
		Metadata:      oscalMetadata("System Security Plan — "+systemName, now),
		ImportProfile: OSCALImportProfile{Href: profile},
		SystemCharacteristics: OSCALSystemCharacteristics{
			SystemIDs: []OSCALSystemID{
				{IdentifierType: "https://zerodaysecurity.com", ID: fmt.Sprintf("zds-tenant-%d", input.TenantID)},
			},
			SystemName:               systemName,
			Description:              "System monitored by ZDS Core security platform",
			SecuritySensitivityLevel: "moderate",
			SystemInfo: OSCALSystemInfo{
				InformationTypes: []OSCALInformationType{
					{
						Title:           "Controlled Unclassified Information",
						Description:     "CUI as defined by NIST SP 800-171",
						Confidentiality: OSCALImpact{Base: "moderate"},
						Integrity:       OSCALImpact{Base: "moderate"},
						Availability:    OSCALImpact{Base: "moderate"},
					},
				},
			},
			SecurityImpactLevel: OSCALSecurityImpactLevel{
				SecurityObjectiveConfidentiality: "moderate",
				SecurityObjectiveIntegrity:       "moderate",
				SecurityObjectiveAvailability:    "moderate",
			},
			Status:                OSCALStatus{State: "operational"},
			AuthorizationBoundary: OSCALAuthBoundary{Description: "All assets monitored by ZDS Core"},
		},
		SystemImplementation:  buildSystemImplementation(input.Assets),
		ControlImplementation: buildControlImplementation(input.Controls),
	}

	return ssp
}

func buildSystemImplementation(assets []model.Asset) OSCALSystemImplementation {
	impl := OSCALSystemImplementation{
		Users: []OSCALUser{
			{UUID: oscalUUID(), Title: "System Administrator"},
		},
	}

	for _, a := range assets {
		title := a.IPAddress
		if a.Hostname != "" {
			title = fmt.Sprintf("%s (%s)", a.Hostname, a.IPAddress)
		}

		comp := OSCALComponent{
			UUID:        oscalUUID(),
			Type:        assetTypeToOSCAL(a.AssetType),
			Title:       title,
			Description: fmt.Sprintf("%s %s asset", a.Context, a.AssetType),
			Status:      OSCALStatus{State: lifecycleToOSCAL(a.LifecycleStatus)},
		}

		var props []OSCALProp
		props = append(props, OSCALProp{Name: "ipv4-address", Value: a.IPAddress})
		if a.Hostname != "" {
			props = append(props, OSCALProp{Name: "hostname", Value: a.Hostname})
		}
		if a.OSFamily != "" {
			props = append(props, OSCALProp{Name: "os-family", Value: a.OSFamily})
		}
		if a.Context != "" {
			props = append(props, OSCALProp{Name: "network-context", Value: a.Context})
		}
		if a.Criticality != "" {
			props = append(props, OSCALProp{Name: "asset-criticality", Value: a.Criticality})
		}
		comp.Props = props
		impl.Components = append(impl.Components, comp)
	}

	return impl
}

func buildControlImplementation(controls []ComplianceControl) OSCALControlImplementation {
	ci := OSCALControlImplementation{
		Description: "Control implementations assessed by ZDS Core automated scanning",
	}

	for _, c := range controls {
		req := OSCALImplementedReq{
			UUID:      oscalUUID(),
			ControlID: c.ControlID,
		}

		var props []OSCALProp
		props = append(props, OSCALProp{Name: "implementation-status", Value: controlStatusToOSCAL(c.Status)})
		if c.CMMCPractice != "" {
			props = append(props, OSCALProp{Name: "cmmc-practice", Value: c.CMMCPractice})
		}
		req.Props = props

		req.Statements = []OSCALStatement{
			{
				StatementID: c.ControlID + "_smt",
				UUID:        oscalUUID(),
				Description: c.Details,
			},
		}

		ci.ImplementedRequirements = append(ci.ImplementedRequirements, req)
	}

	return ci
}

func generateAR(input OSCALInput) *OSCALAssessmentResults {
	now := time.Now().UTC().Format(time.RFC3339)

	ar := &OSCALAssessmentResults{
		UUID:     oscalUUID(),
		Metadata: oscalMetadata("Assessment Results — ZDS Core Scan", now),
		ImportAP: OSCALImportAP{Href: "#"},
		Results: []OSCALResult{
			{
				UUID:         oscalUUID(),
				Title:        "ZDS Core Automated Assessment",
				Description:  "Automated vulnerability and compliance assessment by ZDS Core",
				Start:        now,
				End:          now,
				Observations: buildObservations(input.Findings, input.Assets),
				Findings:     buildARFindings(input.Controls),
			},
		},
	}

	return ar
}

func buildObservations(findings []model.Finding, assets []model.Asset) []OSCALObservation {
	assetMap := make(map[int64]model.Asset)
	for _, a := range assets {
		assetMap[a.ID] = a
	}

	var obs []OSCALObservation
	for _, f := range findings {
		title := f.Title
		desc := fmt.Sprintf("Finding: %s (severity: %s, state: %s)", f.Title, f.Severity, f.State)
		if f.CVEID != "" {
			desc += fmt.Sprintf(", CVE: %s", f.CVEID)
		}

		o := OSCALObservation{
			UUID:        oscalUUID(),
			Title:       title,
			Description: desc,
			Methods:     []string{"AUTOMATED"},
			Collected:   f.DiscoveredAt.UTC().Format(time.RFC3339),
		}

		var props []OSCALProp
		props = append(props, OSCALProp{Name: "severity", Value: f.Severity})
		props = append(props, OSCALProp{Name: "scanner", Value: f.Scanner})
		props = append(props, OSCALProp{Name: "state", Value: f.State})
		if f.CVEID != "" {
			props = append(props, OSCALProp{Name: "cve-id", Value: f.CVEID})
		}
		if f.CVSSBaseScore > 0 {
			props = append(props, OSCALProp{Name: "cvss-score", Value: fmt.Sprintf("%.1f", f.CVSSBaseScore)})
		}
		if f.EPSSScore > 0 {
			props = append(props, OSCALProp{Name: "epss-score", Value: fmt.Sprintf("%.5f", f.EPSSScore)})
		}
		if f.InKEV {
			props = append(props, OSCALProp{Name: "in-kev", Value: "true"})
		}
		if asset, ok := assetMap[f.AssetID]; ok {
			props = append(props, OSCALProp{Name: "asset-ip", Value: asset.IPAddress})
			if asset.Hostname != "" {
				props = append(props, OSCALProp{Name: "asset-hostname", Value: asset.Hostname})
			}
		}
		o.Props = props
		obs = append(obs, o)
	}

	return obs
}

func buildARFindings(controls []ComplianceControl) []OSCALFinding {
	var findings []OSCALFinding
	for _, c := range controls {
		state := "not-satisfied"
		if c.Status == "pass" {
			state = "satisfied"
		}

		f := OSCALFinding{
			UUID:        oscalUUID(),
			Title:       fmt.Sprintf("%s — %s", c.ControlID, c.Title),
			Description: c.Details,
			Target: OSCALTarget{
				Type:     "statement-id",
				TargetID: c.ControlID,
				Status:   OSCALTargetStatus{State: state},
			},
		}

		var props []OSCALProp
		props = append(props, OSCALProp{Name: "assessment-status", Value: c.Status})
		for _, gap := range c.Gaps {
			props = append(props, OSCALProp{Name: "gap", Value: gap})
		}
		f.Props = props
		findings = append(findings, f)
	}

	return findings
}

func generatePOAM(input OSCALInput) *OSCALPOAM {
	now := time.Now().UTC().Format(time.RFC3339)

	poam := &OSCALPOAM{
		UUID:     oscalUUID(),
		Metadata: oscalMetadata("Plan of Action and Milestones — ZDS Core", now),
	}

	// Build POA&M items from open findings
	for _, f := range input.Findings {
		if f.State != model.StateOpen && f.State != model.StateInRemediation {
			continue
		}
		if f.Severity != "critical" && f.Severity != "high" {
			continue
		}

		desc := fmt.Sprintf("Open %s finding: %s", f.Severity, f.Title)
		if f.CVEID != "" {
			desc += fmt.Sprintf(" (%s)", f.CVEID)
		}

		item := OSCALPOAMItem{
			UUID:        oscalUUID(),
			Title:       f.Title,
			Description: desc,
		}

		var props []OSCALProp
		props = append(props, OSCALProp{Name: "severity", Value: f.Severity})
		props = append(props, OSCALProp{Name: "state", Value: f.State})
		if f.CVEID != "" {
			props = append(props, OSCALProp{Name: "cve-id", Value: f.CVEID})
		}
		if f.RemediationDueDate != "" {
			props = append(props, OSCALProp{Name: "remediation-due-date", Value: f.RemediationDueDate})
		}
		if f.AssignedTo != "" {
			props = append(props, OSCALProp{Name: "assigned-to", Value: f.AssignedTo})
		}
		if f.InKEV {
			props = append(props, OSCALProp{Name: "in-kev", Value: "true"})
		}
		item.Props = props
		poam.POAMItems = append(poam.POAMItems, item)
	}

	// Also add POA&M items from failed controls
	for _, c := range input.Controls {
		if c.Status != "fail" && c.Status != "partial" {
			continue
		}

		desc := fmt.Sprintf("Control %s (%s): %s", c.ControlID, c.Status, c.Details)
		for _, gap := range c.Gaps {
			desc += fmt.Sprintf("; GAP: %s", gap)
		}

		item := OSCALPOAMItem{
			UUID:        oscalUUID(),
			Title:       fmt.Sprintf("%s — %s", c.ControlID, c.Title),
			Description: desc,
		}

		var props []OSCALProp
		props = append(props, OSCALProp{Name: "control-id", Value: c.ControlID})
		props = append(props, OSCALProp{Name: "assessment-status", Value: c.Status})
		if c.CMMCPractice != "" {
			props = append(props, OSCALProp{Name: "cmmc-practice", Value: c.CMMCPractice})
		}
		item.Props = props
		poam.POAMItems = append(poam.POAMItems, item)
	}

	return poam
}

func oscalMetadata(title, timestamp string) OSCALMetadata {
	return OSCALMetadata{
		Title:        title,
		LastModified: timestamp,
		Version:      "1.0.0",
		OSCALVersion: "1.1.2",
		Roles: []OSCALRole{
			{ID: "prepared-by", Title: "Prepared By"},
		},
		Parties: []OSCALParty{
			{UUID: oscalUUID(), Type: "organization", Name: "Zero Day Security LLC"},
		},
	}
}

func oscalUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func assetTypeToOSCAL(t string) string {
	switch t {
	case "server":
		return "this-system"
	case "workstation":
		return "this-system"
	case "network":
		return "interconnection"
	default:
		return "this-system"
	}
}

func lifecycleToOSCAL(status string) string {
	switch status {
	case "active":
		return "operational"
	case "eol", "decommissioning":
		return "disposition"
	case "decommissioned":
		return "other"
	default:
		return "operational"
	}
}

func controlStatusToOSCAL(status string) string {
	switch status {
	case "pass":
		return "implemented"
	case "partial":
		return "partially-implemented"
	case "fail":
		return "planned"
	default:
		return "not-applicable"
	}
}
