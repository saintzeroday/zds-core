package feed

import (
	"bufio"
	"bytes"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
)

const (
	maxBlocklistEntries   = 500000
	maxBlocklistLineBytes = 64 << 10
)

// BlocklistEntry represents a single IP or CIDR from a blocklist.
type BlocklistEntry struct {
	Value      string // canonical IP address or masked CIDR
	Quarantine string // nonempty reason to store inactive for review
}

// BlocklistParseResult makes discarded lines and held entries observable.
type BlocklistParseResult struct {
	Entries     []BlocklistEntry
	Rejected    int
	Quarantined int
	Duplicates  int
}

// ParseBlocklist parses a plain text IP blocklist (one IP/CIDR per line, # comments).
func ParseBlocklist(data []byte) ([]BlocklistEntry, error) {
	result, err := ParseBlocklistDetailed(data)
	return result.Entries, err
}

// ParseBlocklistDetailed validates the address token on each non-comment line.
// Remaining whitespace-separated fields are source metadata (e.g. DShield).
// Invalid tokens are counted and dropped; exceeded resource limits fail the
// entire parse so consumers cannot import a silently truncated list.
func ParseBlocklistDetailed(data []byte) (BlocklistParseResult, error) {
	if len(data) > maxFeedBodyBytes {
		return BlocklistParseResult{}, fmt.Errorf("blocklist exceeds the %d byte cap", maxFeedBodyBytes)
	}
	var result BlocklistParseResult
	seen := make(map[string]bool)

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), maxBlocklistLineBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments.
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		// Sources use both comment markers, including without whitespace.
		if idx := strings.IndexAny(line, ";#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		value, quarantine, ok := classifyBlocklistEntry(fields[0])
		if !ok {
			result.Rejected++
			continue
		}
		if seen[value] {
			result.Duplicates++
			continue
		}
		if len(result.Entries) == maxBlocklistEntries {
			return BlocklistParseResult{}, fmt.Errorf("blocklist exceeds the %d entry cap", maxBlocklistEntries)
		}
		seen[value] = true
		if quarantine != "" {
			result.Quarantined++
		}
		result.Entries = append(result.Entries, BlocklistEntry{Value: value, Quarantine: quarantine})
	}

	if err := scanner.Err(); err != nil {
		return BlocklistParseResult{}, fmt.Errorf("scanning blocklist: %w", err)
	}
	return result, nil
}

// These prefixes describe space that must remain inactive pending review.
// Overlap checks also catch a supernet whose base is outside protected space.
var protectedBlocklistPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/32"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	// Narrow mapped prefixes are converted to IPv4 before this check. A
	// larger IPv6 supernet containing mapped space needs review as a whole.
	netip.MustParsePrefix("::ffff:0:0/96"),
}

func classifyBlocklistEntry(token string) (value, quarantine string, ok bool) {
	var prefix netip.Prefix
	if addr, err := netip.ParseAddr(token); err == nil {
		if addr.Zone() != "" {
			return "", "", false
		}
		addr = addr.Unmap()
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	} else {
		var err error
		prefix, err = netip.ParsePrefix(token)
		if err != nil {
			return "", "", false
		}
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
	}
	value = prefix.String()
	if prefix.Bits() == prefix.Addr().BitLen() {
		value = prefix.Addr().String()
	}
	for _, protected := range protectedBlocklistPrefixes {
		if prefix.Overlaps(protected) {
			return value, "overlaps protected address space " + protected.String(), true
		}
	}
	if (prefix.Addr().Is4() && prefix.Bits() < 8) || (prefix.Addr().Is6() && prefix.Bits() < 16) {
		return value, fmt.Sprintf("prefix /%d is too broad to activate", prefix.Bits()), true
	}
	return value, "", true
}

// FetchBlocklist retrieves a blocklist from a local file or URL.
func FetchBlocklist(url, filePath string) ([]BlocklistEntry, string, error) {
	var data []byte
	var source string

	if filePath != "" {
		b, err := readFeedFile(filePath)
		if err != nil {
			return nil, "", fmt.Errorf("reading blocklist file: %w", err)
		}
		data = b
		source = filePath
	} else {
		resp, err := feedClient.Get(url)
		if err != nil {
			return nil, "", fmt.Errorf("fetching blocklist: %w", err)
		}
		defer resp.Body.Close()

		if isRedirect(resp.StatusCode) {
			return nil, "", redirectError("blocklist", resp)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("blocklist returned status %d", resp.StatusCode)
		}

		b, err := readFeedBody(resp.Body, "blocklist")
		if err != nil {
			return nil, "", err
		}
		data = b
		source = url
	}

	entries, err := ParseBlocklist(data)
	if err != nil {
		return nil, "", err
	}
	return entries, source, nil
}
