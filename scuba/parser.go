package scuba

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"
)

// ParseScubaGearJSON parses a ScubaGear ScubaResults.json file into a Report.
//
// ScubaGear's ScubaResults file has a nested shape: top-level keys per product
// (AAD, EXO, Defender, etc.), each containing a "Results" array of items with
// PolicyId / Result / Detail fields. We flatten that into our Report struct.
func ParseScubaGearJSON(r io.Reader, tenant string) (*Report, error) {
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decoding ScubaGear JSON: %w", err)
	}
	rep := &Report{
		Suite:       SuiteM365,
		Tool:        "ScubaGear",
		Tenant:      tenant,
		GeneratedAt: time.Now().UTC(),
	}
	if md, ok := raw["MetaData"]; ok {
		var meta struct {
			ToolVersion string    `json:"ToolVersion"`
			RunTime     time.Time `json:"RunTime"`
			TenantName  string    `json:"TenantName"`
		}
		if err := json.Unmarshal(md, &meta); err == nil {
			rep.ToolVersion = meta.ToolVersion
			if !meta.RunTime.IsZero() {
				rep.GeneratedAt = meta.RunTime
			}
			if tenant == "" && meta.TenantName != "" {
				rep.Tenant = meta.TenantName
			}
		}
	}
	for key, val := range raw {
		if key == "MetaData" {
			continue
		}
		var inner struct {
			Results []struct {
				PolicyID    string `json:"PolicyId"`
				Control     string `json:"Control"`
				Criticality string `json:"Criticality"`
				Result      string `json:"Result"`
				Details     string `json:"Details"`
				Detail      string `json:"Detail"`
			} `json:"Results"`
		}
		if err := json.Unmarshal(val, &inner); err != nil {
			continue
		}
		for _, item := range inner.Results {
			detail := item.Details
			if detail == "" {
				detail = item.Detail
			}
			rep.Results = append(rep.Results, AssessmentResult{
				ID:         item.PolicyID,
				Status:     normalizeStatus(item.Result),
				Detail:     detail,
				Tenant:     rep.Tenant,
				OccurredAt: rep.GeneratedAt,
			})
		}
	}
	rep.Summary = SummarizeReport(rep)
	return rep, nil
}

// ParseScubaGogglesJSON parses a ScubaGoggles ScubaResults.json file into a
// Report. ScubaGoggles writes a similar product-keyed JSON with "Results"
// arrays containing Requirement/Result fields.
func ParseScubaGogglesJSON(r io.Reader, tenant string) (*Report, error) {
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decoding ScubaGoggles JSON: %w", err)
	}
	rep := &Report{
		Suite:       SuiteGWS,
		Tool:        "ScubaGoggles",
		Tenant:      tenant,
		GeneratedAt: time.Now().UTC(),
	}
	if md, ok := raw["MetaData"]; ok {
		var meta struct {
			ToolVersion  string    `json:"ToolVersion"`
			Timestamp    time.Time `json:"Timestamp"`
			Organization string    `json:"Organization"`
		}
		if err := json.Unmarshal(md, &meta); err == nil {
			rep.ToolVersion = meta.ToolVersion
			if !meta.Timestamp.IsZero() {
				rep.GeneratedAt = meta.Timestamp
			}
			if tenant == "" && meta.Organization != "" {
				rep.Tenant = meta.Organization
			}
		}
	}
	for key, val := range raw {
		if key == "MetaData" {
			continue
		}
		var inner struct {
			Results []struct {
				ControlID    string `json:"ControlID"`
				PolicyID     string `json:"PolicyId"`
				Requirement  string `json:"Requirement"`
				Criticality  string `json:"Criticality"`
				Result       string `json:"Result"`
				ReportDetail string `json:"ReportDetails"`
			} `json:"Results"`
		}
		if err := json.Unmarshal(val, &inner); err != nil {
			continue
		}
		for _, item := range inner.Results {
			id := item.PolicyID
			if id == "" {
				id = item.ControlID
			}
			rep.Results = append(rep.Results, AssessmentResult{
				ID:         id,
				Status:     normalizeStatus(item.Result),
				Detail:     item.ReportDetail,
				Tenant:     rep.Tenant,
				OccurredAt: rep.GeneratedAt,
			})
		}
	}
	rep.Summary = SummarizeReport(rep)
	return rep, nil
}

// ParseReportFile auto-detects the suite from a JSON file's name + content and
// returns the parsed Report. "filename" hints at suite (paths containing
// "scubagear" → M365, "scubagoggles" → GWS) but content is the source of truth.
func ParseReportFile(r io.Reader, filename, tenant string) (*Report, error) {
	body, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	lower := strings.ToLower(filepath.Base(filename))
	if strings.Contains(lower, "goggles") || strings.Contains(lower, "gws") {
		return ParseScubaGogglesJSON(stringReader(body), tenant)
	}
	if strings.Contains(lower, "gear") || strings.Contains(lower, "m365") {
		return ParseScubaGearJSON(stringReader(body), tenant)
	}
	// Sniff: look for "MS." vs "GWS." in the body.
	if strings.Contains(string(body), `"MS.`) {
		return ParseScubaGearJSON(stringReader(body), tenant)
	}
	if strings.Contains(string(body), `"GWS.`) {
		return ParseScubaGogglesJSON(stringReader(body), tenant)
	}
	return nil, fmt.Errorf("scuba: unable to identify report type (no MS./GWS. IDs found)")
}

func normalizeStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pass", "passed", "true":
		return StatusPass
	case "fail", "failed", "false":
		return StatusFail
	case "warning", "warn":
		return StatusWarning
	case "error", "errored":
		return StatusError
	case "manual", "manual check", "requires manual review", "n/r":
		return StatusManual
	case "n/a", "na", "not applicable", "skipped":
		return StatusNA
	default:
		return strings.ToLower(s)
	}
}

// stringReader returns an io.Reader for a byte slice without pulling bytes.Reader.
type byteReader struct {
	b   []byte
	off int
}

func stringReader(b []byte) io.Reader { return &byteReader{b: b} }

// Read implements io.Reader over the backing byte slice.
func (r *byteReader) Read(p []byte) (int, error) {
	if r.off >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.off:])
	r.off += n
	return n, nil
}
