package feed

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

const eolBaseURL = "https://endoflife.date/api/"

// EOLCycle represents a single product version lifecycle from endoflife.date.
type EOLCycle struct {
	Cycle           string `json:"cycle"`
	ReleaseDate     string `json:"releaseDate"`
	EOL             string `json:"-"` // parsed from raw (can be date string or bool)
	ExtendedSupport string `json:"-"` // parsed from raw (can be date string or bool)
	Latest          string `json:"latest"`
	LTS             bool   `json:"lts"`
}

// UnmarshalJSON handles the eol and extendedSupport fields which can be string or bool.
func (c *EOLCycle) UnmarshalJSON(data []byte) error {
	type alias EOLCycle
	raw := struct {
		*alias
		EOLRaw     json.RawMessage `json:"eol"`
		ExtSuppRaw json.RawMessage `json:"extendedSupport"`
	}{alias: (*alias)(c)}

	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	c.EOL = parseFlexDate(raw.EOLRaw)
	c.ExtendedSupport = parseFlexDate(raw.ExtSuppRaw)
	return nil
}

// parseFlexDate extracts a date string from a JSON value that may be string or bool.
func parseFlexDate(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		if b {
			return "true" // EOL but no specific date
		}
		return "" // not yet EOL
	}
	return ""
}

// ParseEOLProduct parses a single endoflife.date product response (array of cycles).
func ParseEOLProduct(data []byte) ([]EOLCycle, error) {
	var cycles []EOLCycle
	if err := json.Unmarshal(data, &cycles); err != nil {
		return nil, fmt.Errorf("parsing eol product: %w", err)
	}
	return cycles, nil
}

// ParseEOLBundle parses a multi-product JSON bundle (map of slug → cycles).
func ParseEOLBundle(data []byte) (map[string][]EOLCycle, error) {
	var bundle map[string][]EOLCycle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, fmt.Errorf("parsing eol bundle: %w", err)
	}
	return bundle, nil
}

// FetchEOLProduct fetches EOL data for a single product from the API.
func FetchEOLProduct(slug string) ([]EOLCycle, error) {
	url := eolBaseURL + slug + ".json"
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetching eol data for %s: %w", slug, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil // product not found
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("eol api returned status %d for %s", resp.StatusCode, slug)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, fmt.Errorf("reading eol response: %w", err)
	}
	return ParseEOLProduct(data)
}

// FetchEOLBundle loads EOL data from a local bundle file or fetches from API for the given slugs.
func FetchEOLBundle(filePath string, slugs []string) (map[string][]EOLCycle, string, error) {
	if filePath != "" {
		data, err := os.ReadFile(filePath)
		if err != nil {
			return nil, "", fmt.Errorf("reading eol bundle: %w", err)
		}
		bundle, err := ParseEOLBundle(data)
		if err != nil {
			return nil, "", err
		}
		return bundle, filePath, nil
	}

	bundle := make(map[string][]EOLCycle)
	for _, slug := range slugs {
		cycles, err := FetchEOLProduct(slug)
		if err != nil {
			return nil, "", err
		}
		if cycles != nil {
			bundle[slug] = cycles
		}
	}
	return bundle, eolBaseURL, nil
}

// productInfo maps a software name to its endoflife.date slug and version extraction strategy.
type productInfo struct {
	Slug            string
	VersionStrategy string // "major", "major.minor", "year"
}

// productMap maps lowercase software name prefixes to endoflife.date product info.
var productMap = map[string]productInfo{
	"google chrome":            {Slug: "google-chrome", VersionStrategy: "major"},
	"mozilla firefox":          {Slug: "firefox", VersionStrategy: "major"},
	"microsoft edge":           {Slug: "microsoft-edge", VersionStrategy: "major"},
	"python":                   {Slug: "python", VersionStrategy: "major.minor"},
	"node.js":                  {Slug: "nodejs", VersionStrategy: "major"},
	"nodejs":                   {Slug: "nodejs", VersionStrategy: "major"},
	"java":                     {Slug: "java", VersionStrategy: "major"},
	"openjdk":                  {Slug: "java", VersionStrategy: "major"},
	"windows server":           {Slug: "windows-server", VersionStrategy: "year"},
	"microsoft windows server": {Slug: "windows-server", VersionStrategy: "year"},
	".net framework":           {Slug: "dotnet-framework", VersionStrategy: "major.minor"},
	".net":                     {Slug: "dotnet", VersionStrategy: "major"},
	"openssh":                  {Slug: "openssh", VersionStrategy: "major.minor"},
	"openssl":                  {Slug: "openssl", VersionStrategy: "major.minor"},
	"apache http server":       {Slug: "apache-http-server", VersionStrategy: "major.minor"},
	"nginx":                    {Slug: "nginx", VersionStrategy: "major.minor"},
	"postgresql":               {Slug: "postgresql", VersionStrategy: "major"},
	"mysql":                    {Slug: "mysql", VersionStrategy: "major.minor"},
	"microsoft sql server":     {Slug: "mssqlserver", VersionStrategy: "year"},
	"microsoft office":         {Slug: "microsoft-office", VersionStrategy: "year"},
	"adobe acrobat reader":     {Slug: "adobe-acrobat", VersionStrategy: "year"},
	"7-zip":                    {Slug: "7-zip", VersionStrategy: "major.minor"},
}

// MapProductSlug maps a software name to an endoflife.date product slug.
// Returns the slug and version strategy, or empty strings if no mapping found.
func MapProductSlug(name string) (string, string) {
	lower := strings.ToLower(name)
	// Try exact match first
	if info, ok := productMap[lower]; ok {
		return info.Slug, info.VersionStrategy
	}
	// Try prefix match
	for prefix, info := range productMap {
		if strings.HasPrefix(lower, prefix) {
			return info.Slug, info.VersionStrategy
		}
	}
	return "", ""
}

var (
	reYear       = regexp.MustCompile(`\b(20\d{2})\b`)
	reMajor      = regexp.MustCompile(`^(\d+)`)
	reMajorMinor = regexp.MustCompile(`^(\d+\.\d+)`)
)

// ExtractCycle extracts the version cycle key from a version string using the given strategy.
func ExtractCycle(version, strategy string) string {
	switch strategy {
	case "year":
		if m := reYear.FindString(version); m != "" {
			return m
		}
	case "major.minor":
		if m := reMajorMinor.FindString(version); m != "" {
			return m
		}
	case "major":
		if m := reMajor.FindString(version); m != "" {
			return m
		}
	}
	// Fallback: try major version
	if m := reMajor.FindString(version); m != "" {
		return m
	}
	return ""
}

// MatchCycle finds the EOL cycle matching a version cycle key.
func MatchCycle(cycleKey string, cycles []EOLCycle) *EOLCycle {
	for i := range cycles {
		if cycles[i].Cycle == cycleKey {
			return &cycles[i]
		}
	}
	return nil
}
