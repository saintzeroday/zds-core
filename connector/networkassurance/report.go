// Package networkassurance validates exported Network Assurance reports. It does
// not run the assessment engine or authenticate any report assertion.
package networkassurance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/saintzeroday/zds-core/model"
)

const (
	Schema    = "zds.network-assurance/v1"
	Engine    = "0.4.0"
	Source    = "zds-network-assurance"
	MaxBytes  = 4 << 20
	MaxChecks = 4096
	MaxText   = 16384
	MaxLines  = 50000
)

// These wire types describe the existing exported v1 envelope, not a new engine
// or a shared Core model. Labels and source fingerprints are untrusted metadata.
type Identity struct {
	Customer string `json:"customer"`
	Asset    string `json:"asset"`
}
type Reference struct {
	Publisher string `json:"publisher"`
	URL       string `json:"url"`
	Mapping   string `json:"mapping"`
	Version   string `json:"version"`
}
type Check struct {
	Evaluation  string      `json:"evaluation,omitempty"`
	Category    string      `json:"category,omitempty"`
	References  []Reference `json:"references,omitempty"`
	ID          string      `json:"id"`
	Scope       string      `json:"scope"`
	Title       string      `json:"title"`
	Status      string      `json:"status"`
	Severity    string      `json:"severity"`
	Evidence    string      `json:"evidence"`
	Lines       []int       `json:"lines"`
	Remediation string      `json:"remediation"`
	Reference   string      `json:"reference"`
	Fingerprint string      `json:"fingerprint"`
}
type Coverage struct {
	InputLines      int   `json:"input_lines"`
	RecognizedLines int   `json:"recognized_lines"`
	UnassessedLines []int `json:"unassessed_lines"`
	Passed          int   `json:"passed"`
	Failed          int   `json:"failed"`
	NotAssessed     int   `json:"not_assessed"`
}
type Guidance struct {
	Publisher       string `json:"publisher"`
	SourceURL       string `json:"source_url"`
	Version         string `json:"version"`
	Selection       string `json:"selection"`
	AutomatedChecks int    `json:"automated_checks"`
	ManualTopics    int    `json:"manual_topics"`
}
type Benchmark struct {
	ID                      string `json:"id"`
	Version                 string `json:"version"`
	SourceURL               string `json:"source_url"`
	SourceSHA256            string `json:"source_sha256"`
	TotalRequirements       int    `json:"total_requirements"`
	ImplementedRequirements int    `json:"implemented_requirements"`
	EvaluatedRequirements   int    `json:"evaluated_requirements"`
}
type Report struct {
	Guidance      *Guidance  `json:"guidance,omitempty"`
	Benchmark     *Benchmark `json:"benchmark,omitempty"`
	Profile       string     `json:"profile,omitempty"`
	DeviceVersion string     `json:"device_version,omitempty"`
	Schema        string     `json:"schema"`
	Engine        string     `json:"engine"`
	Identity      Identity   `json:"identity"`
	Platform      string     `json:"platform"`
	GeneratedAt   time.Time  `json:"generated_at"`
	ConfigSHA256  string     `json:"config_sha256"`
	Coverage      Coverage   `json:"coverage"`
	Checks        []Check    `json:"checks"`
	Limitations   []string   `json:"limitations"`
}

var invalid = errors.New("invalid or unsupported network assessment report")
var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$`)

// Read bounds bytes before parsing; errors never echo report content.
func Read(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil || len(b) > MaxBytes {
		return nil, invalid
	}
	if _, err = Parse(b); err != nil {
		return nil, err
	}
	return b, nil
}

// Parse requires exact member names, rejects duplicates (including escaped
// aliases), missing required members, null scalars, unknowns and trailing data.
// Nullable arrays match the standalone encoder's nil slices. Optional objects
// may be omitted but explicit null objects are rejected.
func Parse(b []byte) (*Report, error) {
	if len(b) == 0 || len(b) > MaxBytes || !utf8.Valid(b) {
		return nil, invalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := shape(d, reflect.TypeFor[Report](), 0); err != nil {
		return nil, invalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, invalid
	}
	var r Report
	if json.Unmarshal(b, &r) != nil || validate(&r) != nil {
		return nil, invalid
	}
	return &r, nil
}

// shape validates the exact wire schema before encoding/json's case-insensitive
// struct matching can accept ambiguities. Depth, arrays and decoded text are bounded.
func shape(d *json.Decoder, t reflect.Type, depth int) error {
	if depth > 12 {
		return invalid
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	tok, err := d.Token()
	if err != nil {
		return invalid
	}
	if t == reflect.TypeFor[time.Time]() {
		s, ok := tok.(string)
		if !ok || len(s) > 64 {
			return invalid
		}
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		if tok != json.Delim('{') {
			return invalid
		}
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return invalid
			}
			key, ok := k.(string)
			if !ok || seen[key] {
				return invalid
			}
			seen[key] = true
			found := false
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				if strings.Split(f.Tag.Get("json"), ",")[0] == key {
					found = true
					if shape(d, f.Type, depth+1) != nil {
						return invalid
					}
					break
				}
			}
			if !found {
				return invalid
			}
		}
		for i := 0; i < t.NumField(); i++ {
			tag := strings.Split(t.Field(i).Tag.Get("json"), ",")
			if len(tag) == 1 && !seen[tag[0]] {
				return invalid
			}
		}
		end, e := d.Token()
		if e != nil || end != json.Delim('}') {
			return invalid
		}
	case reflect.Slice:
		if tok == nil {
			return nil
		}
		if tok != json.Delim('[') {
			return invalid
		}
		n := 0
		limit := MaxChecks
		if t.Elem().Kind() == reflect.Int {
			limit = MaxLines
		}
		for d.More() {
			n++
			if n > limit || shape(d, t.Elem(), depth+1) != nil {
				return invalid
			}
		}
		end, e := d.Token()
		if e != nil || end != json.Delim(']') {
			return invalid
		}
	case reflect.String:
		s, ok := tok.(string)
		if !ok || len(s) > MaxText {
			return invalid
		}
		for _, c := range s {
			if c == utf8.RuneError || (unicode.IsControl(c) && c != '\n' && c != '\r' && c != '\t') {
				return invalid
			}
		}
	case reflect.Int:
		n, ok := tok.(json.Number)
		if !ok {
			return invalid
		}
		v, e := strconv.ParseInt(string(n), 10, 32)
		if e != nil || v < 0 || v > MaxLines {
			return invalid
		}
	default:
		return invalid
	}
	return nil
}
func hashOK(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func linesOK(lines []int, n int) bool {
	seen := map[int]bool{}
	for _, l := range lines {
		if l < 1 || l > n || seen[l] {
			return false
		}
		seen[l] = true
	}
	return true
}
func validate(r *Report) error {
	if r.Schema != Schema || r.Engine != Engine || !identifier.MatchString(r.Platform) || !identifier.MatchString(r.Identity.Customer) || !identifier.MatchString(r.Identity.Asset) || !hashOK(r.ConfigSHA256) || r.GeneratedAt.IsZero() || r.GeneratedAt.Year() < 1970 {
		return invalid
	}
	if r.Profile != "" && !identifier.MatchString(r.Profile) {
		return invalid
	}
	if r.Guidance != nil && r.Benchmark != nil {
		return invalid
	}
	c := r.Coverage
	if c.RecognizedLines+len(c.UnassessedLines) > c.InputLines || !linesOK(c.UnassessedLines, c.InputLines) || len(r.Limitations) == 0 || len(r.Limitations) > 128 {
		return invalid
	}
	for _, s := range r.Limitations {
		if strings.TrimSpace(s) == "" {
			return invalid
		}
	}
	counts := map[string]int{}
	seen := map[[2]string]bool{}
	byID := map[string][]Check{}
	auto, manual := 0, 0
	for _, v := range r.Checks {
		key := [2]string{v.ID, v.Scope}
		if seen[key] || !identifier.MatchString(v.ID) || strings.TrimSpace(v.Scope) == "" || strings.TrimSpace(v.Scope) != v.Scope || strings.ContainsFunc(v.Scope, unicode.IsControl) || len(v.Scope) > 512 || strings.TrimSpace(v.Title) == "" || strings.TrimSpace(v.Evidence) == "" || !hashOK(v.Fingerprint) || !linesOK(v.Lines, c.InputLines) || len(v.References) > 32 {
			return invalid
		}
		seen[key] = true
		switch v.Status {
		case "pass", "fail", "not_assessed":
			counts[v.Status]++
		default:
			return invalid
		}
		switch v.Severity {
		case "critical", "high", "medium", "low", "info":
		default:
			return invalid
		}
		switch v.Evaluation {
		case "":
		case "automated_configuration":
			auto++
		case "manual_review":
			manual++
			if v.Status != "not_assessed" {
				return invalid
			}
		default:
			return invalid
		}
		byID[v.ID] = append(byID[v.ID], v)
	}
	if c.Passed != counts["pass"] || c.Failed != counts["fail"] || c.NotAssessed != counts["not_assessed"] {
		return invalid
	}
	if g := r.Guidance; g != nil {
		if g.AutomatedChecks != auto || g.ManualTopics != manual || auto+manual != len(r.Checks) || g.Publisher == "" || g.Selection == "" {
			return invalid
		}
	}
	if b := r.Benchmark; b != nil {
		impl, eval := 0, 0
		for _, checks := range byID {
			implemented, evaluated := true, true
			for _, v := range checks {
				if v.Evaluation != "automated_configuration" {
					implemented = false
				}
				if v.Status == "not_assessed" {
					evaluated = false
				}
			}
			if implemented {
				impl++
				if evaluated {
					eval++
				}
			}
		}
		if b.TotalRequirements != len(byID) || b.ImplementedRequirements != impl || b.EvaluatedRequirements != eval || !hashOK(b.SourceSHA256) || b.ID == "" || b.Version == "" {
			return invalid
		}
	}
	return nil
}

func Hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Findings maps only failures, retaining check detail as untrusted configuration
// evidence. Hex-encoded JSON identity avoids the legacy helper's pipe ambiguity.
// Report labels, generated timestamps and source fingerprints never allocate IDs.
func Findings(r *Report, tenant, asset int64) []model.Finding {
	var out []model.Finding
	for _, c := range r.Checks {
		if c.Status != "fail" {
			continue
		}
		binding, _ := json.Marshal([]string{r.Schema, r.Platform, c.ID, c.Scope})
		evidence, _ := json.Marshal(struct {
			Kind         string `json:"kind"`
			ConfigSHA256 string `json:"config_sha256"`
			Engine       string `json:"engine"`
			Check        Check  `json:"check"`
		}{"untrusted_configuration_report", r.ConfigSHA256, r.Engine, c})
		out = append(out, model.Finding{TenantID: tenant, AssetID: asset, Scanner: Source, ScannerFindingID: c.ID, Category: "network_configuration", Title: c.Title, Severity: c.Severity, Evidence: string(evidence), FingerprintHash: model.Fingerprint(Source, asset, hex.EncodeToString(binding), "configuration-check"), State: model.StateOpen, DiscoveredAt: time.Now().UTC()})
	}
	return out
}
