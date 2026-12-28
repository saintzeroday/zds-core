package freeassess

import (
	"bufio"
	"context"
	"net"
	"strings"
	"time"
)

// whoisServerFor maps a TLD to its WHOIS server. For anything not listed we
// fall back to querying IANA, which returns a referral we do not chase (age
// data is best-effort). This is deliberately small; the report degrades
// gracefully when WHOIS is unavailable.
var whoisServerFor = map[string]string{
	"com":  "whois.verisign-grs.com",
	"net":  "whois.verisign-grs.com",
	"org":  "whois.pir.org",
	"io":   "whois.nic.io",
	"co":   "whois.nic.co",
	"dev":  "whois.nic.google",
	"app":  "whois.nic.google",
	"ai":   "whois.nic.ai",
	"info": "whois.nic.info",
}

// defaultWhois performs a passive WHOIS lookup over TCP/43 against the registry.
// It never contacts the target domain's own infrastructure.
func defaultWhois(ctx context.Context, domain string) (*WhoisInfo, error) {
	labels := strings.Split(domain, ".")
	tld := labels[len(labels)-1]
	server := whoisServerFor[tld]
	if server == "" {
		server = "whois.iana.org"
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(server, "43"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	if _, err := conn.Write([]byte(domain + "\r\n")); err != nil {
		return nil, err
	}

	info := &WhoisInfo{}
	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		key, val, ok := splitWhoisLine(line)
		if !ok {
			continue
		}
		switch {
		case matchKey(key, "registrar") && info.Registrar == "":
			info.Registrar = val
		case matchKey(key, "creation date", "created", "created on", "registered on"):
			if t := parseWhoisTime(val); !t.IsZero() && info.CreatedAt.IsZero() {
				info.CreatedAt = t
			}
		case matchKey(key, "registry expiry date", "expiry date", "expiration date", "expires on"):
			if t := parseWhoisTime(val); !t.IsZero() && info.ExpiresAt.IsZero() {
				info.ExpiresAt = t
			}
		case matchKey(key, "name server", "nserver"):
			fields := strings.Fields(val)
			if len(fields) == 0 {
				continue
			}
			ns := strings.ToLower(fields[0])
			info.NameServers = appendUnique(info.NameServers, ns)
		}
	}
	if err := sc.Err(); err != nil {
		return info, err
	}

	if !info.CreatedAt.IsZero() {
		info.AgeDays = int(time.Since(info.CreatedAt).Hours() / 24)
	}
	return info, nil
}

func splitWhoisLine(line string) (key, val string, ok bool) {
	i := strings.IndexByte(line, ':')
	if i < 0 || strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(line[:i])), strings.TrimSpace(line[i+1:]), true
}

func matchKey(key string, candidates ...string) bool {
	for _, c := range candidates {
		if key == c {
			return true
		}
	}
	return false
}

var whoisTimeFormats = []string{
	time.RFC3339,
	"2006-01-02T15:04:05Z",
	"2006-01-02 15:04:05",
	"2006-01-02",
	"02-Jan-2006",
}

func parseWhoisTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, f := range whoisTimeFormats {
		if t, err := time.Parse(f, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
