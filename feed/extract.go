// Package feed fetches and parses external vulnerability and threat-intel feeds
// into the canonical model.Vulnerability and ThreatArticle shapes the rest of
// ZDS Core consumes.
//
// Two broad families live here:
//
//   - CVE / vuln feeds: NVD (nvd.go, comprehensive upsert source), OSV (osv.go),
//     CISA KEV (kev.go, known-exploited flags), FIRST EPSS (epss.go, exploit
//     probability scores), CVE Vulnrichment (vulnrichment.go), and endoflife.date
//     EOL data (eol.go). Each maps to model.Vulnerability; how each result is
//     merged into the DB is source-specific (see the "Vuln Sync" strategy notes
//     in CLAUDE.md — e.g. KEV only sets exploit fields, EPSS only scores).
//   - RSS threat-intel feeds: Unit 42, Mandiant, Talos, DFIR Report, and IP
//     blocklists — parsed into ThreatArticle with IOCs (IPs/domains/hashes), CVEs,
//     and MITRE ATT&CK TTPs extracted from the text.
//
// Every source follows the same Parse/Fetch split: ParseXxx(data []byte) is a
// pure, fixture-tested parser; FetchXxx reads either a local file (offline mode)
// or hits the live API/URL, then parses. This file (extract.go) holds the shared
// ThreatArticle type, the RSS plumbing, and the cross-article Extract* dedup
// helpers; regex extractors for IOCs/CVEs/TTPs live alongside them.
//
// Gotchas: the NVD API is rate-limited — FetchNVD sleeps between pages (slower
// without an API key) and paginates internally. Offline parsing is always
// available by passing a filePath.
//
// Where to look if it breaks: a feed returning nothing → check the live URL /
// status code in the relevant FetchXxx; bad field mapping → the source's mapXxx
// / ParseXxx; missing IOCs → the extractIPs/extractDomains/extractHashes regexes.
package feed

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// ThreatArticle represents a parsed threat intel article with extracted indicators.
// Used by all RSS-based feed parsers (Unit 42, Mandiant, Talos, DFIR Report).
type ThreatArticle struct {
	Title       string
	Link        string
	PublishedAt time.Time
	Source      string   // "unit42", "mandiant", "talos", "dfir"
	CVEs        []string // CVE-YYYY-NNNNN
	IPs         []string // IPv4 addresses (public only)
	Domains     []string // domain names (filtered)
	Hashes      []string // SHA-256, SHA-1, MD5
	TTPs        []string // MITRE ATT&CK technique IDs (T1234, T1234.001)
}

// ExtractAllCVEs returns a deduplicated list of all CVE IDs across articles.
func ExtractAllCVEs(articles []ThreatArticle) []string {
	return collectThreatField(articles, func(a ThreatArticle) []string { return a.CVEs })
}

// ExtractAllIOCs returns deduplicated IOCs (IPs + domains + hashes) across articles.
func ExtractAllIOCs(articles []ThreatArticle) (ips, domains, hashes []string) {
	ips = collectThreatField(articles, func(a ThreatArticle) []string { return a.IPs })
	domains = collectThreatField(articles, func(a ThreatArticle) []string { return a.Domains })
	hashes = collectThreatField(articles, func(a ThreatArticle) []string { return a.Hashes })
	return
}

// ExtractAllTTPs returns deduplicated MITRE ATT&CK technique IDs across articles.
func ExtractAllTTPs(articles []ThreatArticle) []string {
	return collectThreatField(articles, func(a ThreatArticle) []string { return a.TTPs })
}

// parseRSSToArticles parses standard RSS XML and extracts intel from each item.
func parseRSSToArticles(data []byte, source string) ([]ThreatArticle, error) {
	var feed rssRoot
	if err := xml.Unmarshal(data, &feed); err != nil {
		return nil, fmt.Errorf("parsing %s rss feed: %w", source, err)
	}

	var articles []ThreatArticle
	for _, item := range feed.Channel.Items {
		text := strings.Join([]string{item.Title, item.Description, item.Content}, " ")
		pubTime := parseRSSDate(item.PubDate)

		articles = append(articles, ThreatArticle{
			Title:       item.Title,
			Link:        item.Link,
			PublishedAt: pubTime,
			Source:      source,
			CVEs:        dedup(cvePattern.FindAllString(text, -1)),
			IPs:         extractIPs(text),
			Domains:     extractDomains(text),
			Hashes:      extractHashes(text),
			TTPs:        dedup(mitrePattern.FindAllString(text, -1)),
		})
	}

	return articles, nil
}

// fetchRSSFeed retrieves RSS data from a local file or URL.
func fetchRSSFeed(feedURL, filePath, source string) ([]byte, string, error) {
	if filePath != "" {
		b, err := os.ReadFile(filePath)
		if err != nil {
			return nil, "", fmt.Errorf("reading %s feed file: %w", source, err)
		}
		return b, filePath, nil
	}

	resp, err := feedClient.Get(feedURL)
	if err != nil {
		return nil, "", fmt.Errorf("fetching %s feed: %w", source, err)
	}
	defer resp.Body.Close()

	if isRedirect(resp.StatusCode) {
		return nil, "", redirectError(source+" feed", resp)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("%s feed returned status %d", source, resp.StatusCode)
	}

	b, err := readFeedBody(resp.Body, source)
	if err != nil {
		return nil, "", err
	}
	return b, feedURL, nil
}

// parseRSSDate tries multiple common RSS date formats.
func parseRSSDate(s string) time.Time {
	formats := []string{
		time.RFC1123Z,
		time.RFC1123,
		"Mon, 02 Jan 2006 15:04:05 -0700",
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04:05-07:00",
		"Mon, 2 Jan 2006 15:04:05 -0700",
	}
	for _, f := range formats {
		if t, err := time.Parse(f, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func collectThreatField(articles []ThreatArticle, fn func(ThreatArticle) []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, a := range articles {
		for _, v := range fn(a) {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}
