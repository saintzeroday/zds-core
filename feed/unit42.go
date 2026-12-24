package feed

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

const unit42FeedURL = "https://unit42.paloaltonetworks.com/feed/"

// IOC extraction patterns.
var (
	cvePattern    = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	ipv4Pattern   = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b`)
	domainPattern = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|info|biz|xyz|top|cc|ru|cn|tk|de|uk|fr|nl|br|in|jp|au|gov|mil|edu)\b`)
	sha256Pattern = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	sha1Pattern   = regexp.MustCompile(`\b[0-9a-fA-F]{40}\b`)
	md5Pattern    = regexp.MustCompile(`\b[0-9a-fA-F]{32}\b`)
	mitrePattern  = regexp.MustCompile(`\bT\d{4}(?:\.\d{3})?\b`)
)

// Unit42Article represents a parsed Unit 42 threat brief with extracted intel.
type Unit42Article struct {
	Title       string
	Link        string
	PublishedAt time.Time
	CVEs        []string // CVE-YYYY-NNNNN
	IPs         []string // IPv4 addresses (public only)
	Domains     []string // domain names (filtered)
	Hashes      []string // SHA-256, SHA-1, MD5
	TTPs        []string // MITRE ATT&CK technique IDs (T1234, T1234.001)
}

type rssRoot struct {
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Items []rssItem `xml:"item"`
}

type rssItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	PubDate     string `xml:"pubDate"`
	Description string `xml:"description"`
	Content     string `xml:"http://purl.org/rss/1.0/modules/content/ encoded"`
}

// ParseUnit42Feed parses Unit 42 RSS feed XML and extracts CVEs, IOCs, and TTPs.
func ParseUnit42Feed(data []byte) ([]Unit42Article, error) {
	var feed rssRoot
	if err := xml.Unmarshal(data, &feed); err != nil {
		return nil, fmt.Errorf("parsing unit42 rss feed: %w", err)
	}

	var articles []Unit42Article
	for _, item := range feed.Channel.Items {
		text := strings.Join([]string{item.Title, item.Description, item.Content}, " ")
		pubTime, _ := time.Parse(time.RFC1123Z, item.PubDate)

		articles = append(articles, Unit42Article{
			Title:       item.Title,
			Link:        item.Link,
			PublishedAt: pubTime,
			CVEs:        dedup(cvePattern.FindAllString(text, -1)),
			IPs:         extractIPs(text),
			Domains:     extractDomains(text),
			Hashes:      extractHashes(text),
			TTPs:        dedup(mitrePattern.FindAllString(text, -1)),
		})
	}

	return articles, nil
}

// ExtractCVEs returns a deduplicated list of all CVE IDs across all articles.
func ExtractCVEs(articles []Unit42Article) []string {
	return collectField(articles, func(a Unit42Article) []string { return a.CVEs })
}

// ExtractIOCs returns deduplicated IOCs (IPs + domains + hashes) across all articles.
func ExtractIOCs(articles []Unit42Article) (ips, domains, hashes []string) {
	ips = collectField(articles, func(a Unit42Article) []string { return a.IPs })
	domains = collectField(articles, func(a Unit42Article) []string { return a.Domains })
	hashes = collectField(articles, func(a Unit42Article) []string { return a.Hashes })
	return
}

// ExtractTTPs returns deduplicated MITRE ATT&CK technique IDs across all articles.
func ExtractTTPs(articles []Unit42Article) []string {
	return collectField(articles, func(a Unit42Article) []string { return a.TTPs })
}

// FetchUnit42 retrieves the Unit 42 RSS feed from a local file or the live URL.
func FetchUnit42(filePath string) ([]Unit42Article, string, error) {
	var data []byte
	var source string

	if filePath != "" {
		b, err := os.ReadFile(filePath)
		if err != nil {
			return nil, "", fmt.Errorf("reading unit42 feed file: %w", err)
		}
		data = b
		source = filePath
	} else {
		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Get(unit42FeedURL)
		if err != nil {
			return nil, "", fmt.Errorf("fetching unit42 feed: %w", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("unit42 feed returned status %d", resp.StatusCode)
		}

		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, "", fmt.Errorf("reading unit42 response: %w", err)
		}
		data = b
		source = unit42FeedURL
	}

	articles, err := ParseUnit42Feed(data)
	if err != nil {
		return nil, "", err
	}
	return articles, source, nil
}

func extractIPs(text string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, ip := range ipv4Pattern.FindAllString(text, -1) {
		if isPrivateIP(ip) || seen[ip] {
			continue
		}
		seen[ip] = true
		out = append(out, ip)
	}
	return out
}

func extractDomains(text string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, d := range domainPattern.FindAllString(text, -1) {
		lower := strings.ToLower(d)
		if isCommonDomain(lower) || seen[lower] {
			continue
		}
		seen[lower] = true
		out = append(out, lower)
	}
	return out
}

func extractHashes(text string) []string {
	seen := make(map[string]bool)
	var out []string

	// SHA-256 first to avoid substring false positives.
	for _, h := range sha256Pattern.FindAllString(text, -1) {
		lower := strings.ToLower(h)
		if !seen[lower] {
			seen[lower] = true
			out = append(out, lower)
		}
	}
	for _, h := range sha1Pattern.FindAllString(text, -1) {
		lower := strings.ToLower(h)
		if !seen[lower] && !isSubstringOfAny(lower, out) {
			seen[lower] = true
			out = append(out, lower)
		}
	}
	for _, h := range md5Pattern.FindAllString(text, -1) {
		lower := strings.ToLower(h)
		if !seen[lower] && !isSubstringOfAny(lower, out) {
			seen[lower] = true
			out = append(out, lower)
		}
	}
	return out
}

func isSubstringOfAny(s string, list []string) bool {
	for _, item := range list {
		if len(item) > len(s) && strings.Contains(item, s) {
			return true
		}
	}
	return false
}

func dedup(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, s := range items {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func collectField(articles []Unit42Article, fn func(Unit42Article) []string) []string {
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

func isPrivateIP(ip string) bool {
	return strings.HasPrefix(ip, "10.") ||
		strings.HasPrefix(ip, "127.") ||
		strings.HasPrefix(ip, "192.168.") ||
		strings.HasPrefix(ip, "172.16.") || strings.HasPrefix(ip, "172.17.") ||
		strings.HasPrefix(ip, "172.18.") || strings.HasPrefix(ip, "172.19.") ||
		strings.HasPrefix(ip, "172.20.") || strings.HasPrefix(ip, "172.21.") ||
		strings.HasPrefix(ip, "172.22.") || strings.HasPrefix(ip, "172.23.") ||
		strings.HasPrefix(ip, "172.24.") || strings.HasPrefix(ip, "172.25.") ||
		strings.HasPrefix(ip, "172.26.") || strings.HasPrefix(ip, "172.27.") ||
		strings.HasPrefix(ip, "172.28.") || strings.HasPrefix(ip, "172.29.") ||
		strings.HasPrefix(ip, "172.30.") || strings.HasPrefix(ip, "172.31.") ||
		strings.HasPrefix(ip, "169.254.") ||
		ip == "0.0.0.0" || ip == "255.255.255.255"
}

func isCommonDomain(d string) bool {
	common := []string{
		"google.com", "microsoft.com", "github.com", "amazonaws.com",
		"cloudflare.com", "apple.com", "mozilla.org", "w3.org",
		"schema.org", "example.com", "example.org", "example.net",
		"paloaltonetworks.com", "unit42.paloaltonetworks.com",
	}
	for _, c := range common {
		if d == c || strings.HasSuffix(d, "."+c) {
			return true
		}
	}
	return false
}
