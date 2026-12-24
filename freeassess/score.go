package freeassess

import (
	"fmt"
	"sort"
	"strings"
)

// severityRank orders findings; higher = more severe.
var severityRank = map[string]int{
	SeverityCritical: 5,
	SeverityHigh:     4,
	SeverityMedium:   3,
	SeverityLow:      2,
	SeverityInfo:     1,
}

// riskyPorts maps a port to a plain-English service name and severity when it
// is exposed to the internet.
var riskyPorts = map[int]struct {
	name     string
	severity string
	gloss    string
}{
	3389:  {"Remote Desktop (RDP)", SeverityCritical, "lets someone control the computer's screen and keyboard from anywhere"},
	22:    {"SSH remote login", SeverityMedium, "a remote command line into the server"},
	23:    {"Telnet", SeverityCritical, "a remote login that sends passwords in plain text"},
	445:   {"Windows file sharing (SMB)", SeverityCritical, "shares Windows files and printers — a common ransomware entry point"},
	3306:  {"MySQL database", SeverityCritical, "a database that should never be reachable from the internet"},
	5432:  {"PostgreSQL database", SeverityCritical, "a database that should never be reachable from the internet"},
	27017: {"MongoDB database", SeverityCritical, "a database that should never be reachable from the internet"},
	6379:  {"Redis data store", SeverityCritical, "an in-memory data store that is usually left unauthenticated"},
	9200:  {"Elasticsearch", SeverityHigh, "a search database that often exposes all its data if left open"},
	21:    {"FTP file transfer", SeverityHigh, "a file transfer service that sends credentials in plain text"},
	5900:  {"VNC remote desktop", SeverityHigh, "remote screen control, often with weak or no password"},
	1433:  {"Microsoft SQL Server", SeverityCritical, "a database that should never be reachable from the internet"},
}

// synthesizeFindings turns the raw check data into report-ready findings,
// ranked most-severe first.
func (a *Assessor) synthesizeFindings(r *Result) []Finding {
	var f []Finding

	f = append(f, shodanFindings(r)...)
	f = append(f, emailFindings(r)...)
	f = append(f, certFindings(r)...)
	f = append(f, dnsFindings(r)...)

	sort.SliceStable(f, func(i, j int) bool {
		return severityRank[f[i].Severity] > severityRank[f[j].Severity]
	})
	return f
}

func shodanFindings(r *Result) []Finding {
	if r.Shodan == nil {
		return nil
	}
	var f []Finding
	for _, h := range r.Shodan.Hosts {
		label := h.IP
		if len(h.Hostnames) > 0 {
			label = h.Hostnames[0] + " (" + h.IP + ")"
		}
		for _, p := range h.OpenPorts {
			if rp, ok := riskyPorts[p]; ok {
				f = append(f, Finding{
					ID:          fmt.Sprintf("exposure-%s-%d", h.IP, p),
					Title:       fmt.Sprintf("%s is exposed to the internet on %s", rp.name, label),
					Severity:    rp.severity,
					Category:    "exposure",
					Description: fmt.Sprintf("Port %d (%s) is reachable from anywhere on the internet — %s.", p, rp.name, rp.gloss),
					Fix:         fmt.Sprintf("Put %s behind your VPN or firewall so only trusted networks can reach it, or turn it off if it is not needed. Ask your IT provider to restrict port %d.", rp.name, p),
					Evidence:    fmt.Sprintf("Shodan last saw port %d open on %s (%s).", p, h.IP, valueOr(h.LastSeen, "recently")),
				})
			}
		}
		if len(h.Vulns) > 0 {
			f = append(f, Finding{
				ID:          "vulns-" + h.IP,
				Title:       fmt.Sprintf("%d known vulnerabilities reported on %s", len(h.Vulns), label),
				Severity:    SeverityHigh,
				Category:    "exposure",
				Description: "Shodan associates published security vulnerabilities (CVEs) with software versions seen on this host. These are inferred from version banners and may not all be exploitable, but they indicate out-of-date software.",
				Fix:         "Apply the latest security updates to the software on this host. Share the CVE list below with whoever maintains the server.",
				Evidence:    "CVEs: " + strings.Join(firstN(h.Vulns, 8), ", "),
			})
		}
	}
	return f
}

func emailFindings(r *Result) []Finding {
	if r.Email == nil {
		return nil
	}
	var f []Finding
	e := r.Email

	if e.SPFRecord == "" {
		f = append(f, Finding{
			ID:          "email-no-spf",
			Title:       "No SPF record — anyone can forge email from your domain",
			Severity:    SeverityHigh,
			Category:    "email",
			Description: "SPF (Sender Policy Framework) is a DNS record that lists which mail servers are allowed to send email as your domain. Without it, scammers can send phishing emails that appear to come from you.",
			Fix:         "Add an SPF TXT record listing your mail providers. If you use Google Workspace or Microsoft 365, they publish the exact record to copy. A common starting point is a record beginning with \"v=spf1\".",
		})
	}
	if e.DMARCRecord == "" {
		f = append(f, Finding{
			ID:          "email-no-dmarc",
			Title:       "No DMARC record — no protection against email spoofing",
			Severity:    SeverityHigh,
			Category:    "email",
			Description: "DMARC tells receiving mail servers what to do with email that fails authentication — for example, reject forged messages. Without it, spoofed email in your name is more likely to land in inboxes.",
			Fix:         "Add a DMARC TXT record at _dmarc.yourdomain. Start in monitoring mode (policy \"none\") to see reports, then tighten to \"quarantine\" or \"reject\".",
		})
	} else if strings.EqualFold(e.DMARCPolicy, "none") {
		f = append(f, Finding{
			ID:          "email-dmarc-none",
			Title:       "DMARC is set to monitor-only — spoofed email is not blocked",
			Severity:    SeverityMedium,
			Category:    "email",
			Description: "Your DMARC policy is \"none\", which means forged email is watched but still delivered. It is a good first step but does not yet protect your recipients.",
			Fix:         "Once you have confirmed your legitimate mail passes, change the DMARC policy from \"none\" to \"quarantine\" or \"reject\".",
		})
	}
	if !e.DKIMFound {
		f = append(f, Finding{
			ID:          "email-no-dkim",
			Title:       "No DKIM signature detected on common selectors",
			Severity:    SeverityMedium,
			Category:    "email",
			Description: "DKIM adds a cryptographic signature to your outgoing email so receivers can verify it was not tampered with. We did not find a DKIM record on the usual selector names (this can be a false negative if you use a custom selector).",
			Fix:         "Enable DKIM signing with your email provider and publish the DKIM public key they give you as a DNS record.",
		})
	}
	return f
}

func certFindings(r *Result) []Finding {
	var f []Finding
	for _, c := range r.Certificates {
		host := valueOr(c.Host, c.Subject)
		if c.IsExpired {
			f = append(f, Finding{
				ID:          "cert-expired-" + host,
				Title:       "Expired TLS certificate on " + host,
				Severity:    SeverityHigh,
				Category:    "tls",
				Description: "The security certificate (the padlock in the browser) has expired. Visitors will see scary browser warnings and some software will refuse to connect.",
				Fix:         "Renew the TLS certificate. If you use Let's Encrypt, set up automatic renewal so this does not recur.",
				Evidence:    "Certificate expired " + c.NotAfter.Format("2006-01-02"),
			})
		} else if c.IsExpiringSoon {
			f = append(f, Finding{
				ID:          "cert-expiring-" + host,
				Title:       "TLS certificate expiring soon on " + host,
				Severity:    SeverityMedium,
				Category:    "tls",
				Description: "The security certificate will expire within 30 days. If it lapses, visitors will see browser warnings.",
				Fix:         "Renew the certificate now and enable auto-renewal.",
				Evidence:    "Expires " + c.NotAfter.Format("2006-01-02"),
			})
		}
		if c.IsWeakAlgo {
			f = append(f, Finding{
				ID:          "cert-weak-" + host,
				Title:       "Weak certificate signature on " + host,
				Severity:    SeverityMedium,
				Category:    "tls",
				Description: "The certificate uses an outdated signing method (such as SHA-1) that is no longer considered safe.",
				Fix:         "Reissue the certificate with a modern algorithm (SHA-256 or better). Any current certificate authority does this by default.",
			})
		}
	}
	return f
}

func dnsFindings(r *Result) []Finding {
	var f []Finding
	if r.Whois != nil && r.Whois.AgeDays > 0 && r.Whois.AgeDays < 90 {
		f = append(f, Finding{
			ID:          "domain-young",
			Title:       "Domain was registered recently",
			Severity:    SeverityInfo,
			Category:    "hygiene",
			Description: fmt.Sprintf("This domain is about %d days old. That is not a problem by itself, but brand-new domains are sometimes used in scams, so partners may treat your email with extra suspicion.", r.Whois.AgeDays),
			Fix:         "No action needed. As the domain ages and builds a sending reputation, this resolves on its own.",
		})
	}
	return f
}

// scorePosture computes a 0-100 posture score (higher is better) and a letter
// grade. It starts at 100 and deducts weighted penalties per finding severity,
// so the score tracks the findings the owner actually sees.
func (a *Assessor) scorePosture(r *Result) (int, string) {
	score := 100
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			score -= 25
		case SeverityHigh:
			score -= 15
		case SeverityMedium:
			score -= 8
		case SeverityLow:
			score -= 3
		}
	}
	if score < 0 {
		score = 0
	}
	return score, grade(score)
}

func grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}

// limitations is the honest "what passive assessment cannot see" section.
func limitations() []string {
	return []string{
		"We never connected to your servers. Everything here comes from public data (DNS, Certificate Transparency logs, WHOIS) and third-party scan databases (Shodan) that scan the internet independently.",
		"We cannot see anything behind a login, a firewall, or a VPN — only what is exposed to the public internet.",
		"Open ports and services come from Shodan's own periodic scans, so they may be a few days old and may miss hosts Shodan has not scanned.",
		"Certificate details come from Certificate Transparency logs and Shodan banners, not a live check of your site, so a very recent certificate change may not appear yet.",
		"Vulnerabilities (CVEs) are inferred from software version banners and are not confirmed to be exploitable — they indicate out-of-date software, not a proven breach.",
		"We only probed common subdomain names and names found in public certificate logs; a private or unusual subdomain may not be listed.",
		"This is a starting picture, not a full penetration test. A paid assessment actively and safely tests the things passive recon cannot reach.",
	}
}

func valueOr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func firstN(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func isWeakSigAlg(alg string) bool {
	a := strings.ToLower(alg)
	return strings.Contains(a, "sha1") || strings.Contains(a, "md5")
}
