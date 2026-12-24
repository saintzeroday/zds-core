// parser.go extracts indicators of compromise (IOCs) from freeform text
// using regex-based pattern matching.
//
// Extraction order matters for hash deduplication:
//  1. SHA-256 (64 hex chars) - extracted first
//  2. SHA-1 (40 hex chars) - skipped if it's a substring of an already-matched SHA-256
//  3. MD5 (32 hex chars) - skipped if it's a substring of a longer hash
//
// This prevents a single SHA-256 hash from being counted three times as
// SHA-256 + SHA-1 + MD5 (since shorter hashes are substrings of longer ones).
//
// Filtering:
//   - Private/reserved IPv4 ranges (RFC 1918, loopback, link-local) are excluded
//   - Common benign domains (google.com, github.com, etc.) are excluded
//   - CVE IDs are uppercased for consistency
package threatintel

import (
	"net"
	"regexp"
	"strings"
	"time"
)

// Compiled regexes for IOC extraction. These are package-level vars
// because regexp.MustCompile is safe for concurrent use.
var (
	ipv4RE   = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b`)
	domainRE = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|info|biz|xyz|top|cc|ru|cn|tk|de|uk|fr|nl|br|in|jp|au|gov|mil|edu)\b`)
	sha256RE = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	sha1RE   = regexp.MustCompile(`\b[0-9a-fA-F]{40}\b`)
	md5RE    = regexp.MustCompile(`\b[0-9a-fA-F]{32}\b`)
	urlRE    = regexp.MustCompile(`https?://[^\s"'<>]+`)
	cveRE    = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
)

// commonDomains contains domains to exclude from IOC extraction.
var commonDomains = map[string]bool{
	"google.com":     true,
	"microsoft.com":  true,
	"apple.com":      true,
	"amazon.com":     true,
	"github.com":     true,
	"cloudflare.com": true,
	"facebook.com":   true,
	"twitter.com":    true,
	"linkedin.com":   true,
	"youtube.com":    true,
	"wikipedia.org":  true,
	"mozilla.org":    true,
	"w3.org":         true,
	"example.com":    true,
	"example.org":    true,
	"example.net":    true,
	"localhost.com":  true,
}

// ExtractIOCsFromText extracts IOC entries from freeform text.
func ExtractIOCsFromText(text, source string) []IOCEntry {
	now := time.Now()
	var entries []IOCEntry
	seen := make(map[string]bool)

	add := func(iocType, value string) {
		key := iocType + ":" + value
		if seen[key] {
			return
		}
		seen[key] = true
		entries = append(entries, IOCEntry{
			Type:      iocType,
			Value:     value,
			Source:    source,
			Severity: "medium",
			FirstSeen: now,
			LastSeen:  now,
			Active:    true,
		})
	}

	// Extract IPv4 addresses (exclude private/reserved ranges).
	for _, ip := range ipv4RE.FindAllString(text, -1) {
		if !isPrivateIP(ip) {
			add(IOCTypeIP, ip)
		}
	}

	// Extract domains (exclude common benign domains).
	for _, d := range domainRE.FindAllString(text, -1) {
		d = strings.ToLower(d)
		if !commonDomains[d] {
			add(IOCTypeDomain, d)
		}
	}

	// Extract SHA-256 hashes.
	for _, h := range sha256RE.FindAllString(text, -1) {
		add(IOCTypeHashSHA256, strings.ToLower(h))
	}

	// Extract SHA-1 hashes (exclude those already matched as SHA-256 substrings).
	for _, h := range sha1RE.FindAllString(text, -1) {
		h = strings.ToLower(h)
		if !seen[IOCTypeHashSHA256+":"+h] && !containsSubstring(seen, IOCTypeHashSHA256, h) {
			add(IOCTypeHashSHA1, h)
		}
	}

	// Extract MD5 hashes (exclude those already matched as longer hashes).
	for _, h := range md5RE.FindAllString(text, -1) {
		h = strings.ToLower(h)
		if !containsSubstring(seen, IOCTypeHashSHA256, h) && !containsSubstring(seen, IOCTypeHashSHA1, h) {
			add(IOCTypeHashMD5, h)
		}
	}

	// Extract URLs.
	for _, u := range urlRE.FindAllString(text, -1) {
		add(IOCTypeURL, u)
	}

	// Extract CVE IDs.
	for _, c := range cveRE.FindAllString(text, -1) {
		add(IOCTypeCVE, strings.ToUpper(c))
	}

	return entries
}

// isPrivateIP returns true for private, loopback, and reserved IPv4 addresses.
func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return true // unparseable = exclude
	}
	ip = ip.To4()
	if ip == nil {
		return true
	}
	// 10.0.0.0/8
	if ip[0] == 10 {
		return true
	}
	// 172.16.0.0/12
	if ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31 {
		return true
	}
	// 192.168.0.0/16
	if ip[0] == 192 && ip[1] == 168 {
		return true
	}
	// 127.0.0.0/8 (loopback)
	if ip[0] == 127 {
		return true
	}
	// 0.0.0.0
	if ip[0] == 0 {
		return true
	}
	// 169.254.0.0/16 (link-local)
	if ip[0] == 169 && ip[1] == 254 {
		return true
	}
	return false
}

// containsSubstring checks if any key for the given IOC type contains the hash as a substring.
func containsSubstring(seen map[string]bool, iocType, hash string) bool {
	for key := range seen {
		if strings.HasPrefix(key, iocType+":") {
			val := strings.TrimPrefix(key, iocType+":")
			if strings.Contains(val, hash) {
				return true
			}
		}
	}
	return false
}
