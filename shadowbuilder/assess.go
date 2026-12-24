package shadowbuilder

import (
	"regexp"
	"strings"
)

// --- signal tables (all matched case-insensitively against served content) ---

// adminMarkers indicate an administrative surface. If present on a 200 response
// with no login gate, the app is serving admin to anyone with the URL — the
// worst-case auth posture.
var adminMarkers = []string{
	"admin dashboard", "admin panel", "administrator", "/admin", "user management",
	"manage users", "system settings", "edit record", "delete record", "add user",
}

// loginMarkers indicate an authentication gate.
var loginMarkers = []string{
	"sign in", "log in", "login", "password", "username", "authenticate",
	"forgot password", "type=\"password\"", "type='password'",
}

// sensitiveFieldMarkers indicate a PII/financial data surface. Presence is
// flagged; values are NEVER collected.
var sensitiveFieldMarkers = []string{
	"ssn", "social security", "date of birth", "dob", "credit card", "card number",
	"cardnumber", "cvv", "routing number", "account number", "salary", "tax id",
	"passport", "driver's license", "patient", "diagnosis", "medical record",
	"bank account", "iban",
}

// connectedSystemPatterns map a content signal to a ConnectedSystem kind+identifier.
var connectedSystemPatterns = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"ai_api", regexp.MustCompile(`(?i)(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.mistral\.ai|api\.cohere\.ai)`)},
	{"crm", regexp.MustCompile(`(?i)([a-z0-9-]+\.my\.salesforce\.com|\.force\.com|hubspot\.com|dynamics\.com)`)},
	{"m365", regexp.MustCompile(`(?i)(graph\.microsoft\.com|login\.microsoftonline\.com|sharepoint\.com)`)},
	{"bi", regexp.MustCompile(`(?i)(app\.powerbi\.com|tableau\.com|looker\.com|lookerstudio\.google\.com)`)},
	{"erp", regexp.MustCompile(`(?i)(\.netsuite\.com|sap\.com|workday\.com)`)},
	{"database", regexp.MustCompile(`(?i)(\.supabase\.co|\.firebaseio\.com|\.rds\.amazonaws\.com|mongodb\+srv://)`)},
}

// oauthPattern extracts OAuth client IDs and redirect URIs (connection evidence).
var oauthPattern = regexp.MustCompile(`(?i)(client_id|redirect_uri)=([^&"'\s]+)`)

// platformByHostSuffix maps a vibe-coding host suffix to a platform label.
var platformByHostSuffix = map[string]string{
	".replit.app": "replit", ".lovable.app": "lovable", ".vercel.app": "vercel",
	".streamlit.app": "streamlit", ".bubbleapps.io": "bubble", ".glitch.me": "glitch",
	".retool.com": "retool", ".softr.app": "softr", ".netlify.app": "netlify",
	".onrender.com": "render", ".herokuapp.com": "heroku", ".web.app": "firebase",
}

// assess turns a probe response into a ShadowApp. It is the non-exploitative
// classifier: it inspects only volunteered content, redacts any secrets it sees,
// flags (never collects) sensitive surfaces, and infers auth posture and
// connected systems.
func (s *ExternalScanner) assess(rawURL string, resp *ProbeResponse, scope Scope) *ShadowApp {
	host := hostOf(rawURL)
	bodyLower := strings.ToLower(resp.Body)

	app := &ShadowApp{
		Source:         SourceExternal,
		Name:           extractTitle(resp.Body),
		URL:            resp.FinalURL,
		Platform:       platformOf(host),
		Runtime:        "web",
		Reachability:   ReachUnreachable,
		AuthPosture:    AuthUnknown,
		LifecycleState: LifecycleNew,
	}
	if app.Name == "" {
		app.Name = host
	}
	if resp.FinalURL == "" {
		app.URL = rawURL
	}

	// Reachability: any HTTP response means reachable.
	if resp.StatusCode > 0 {
		app.Reachability = ReachReachable
	}

	// Auth posture.
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		app.AuthPosture = AuthLoginWall
	case resp.StatusCode >= 200 && resp.StatusCode < 400:
		hasAdmin := containsAny(bodyLower, adminMarkers)
		hasLogin := containsAny(bodyLower, loginMarkers)
		switch {
		case hasAdmin && !hasLogin:
			app.AuthPosture = AuthDefaultAdmin // admin surface, no gate (worst case)
		case hasLogin:
			app.AuthPosture = AuthLoginWall
		default:
			app.AuthPosture = AuthOpen
		}
	}

	// Sensitive surface — flag presence only.
	app.SensitiveSurface = containsAny(bodyLower, sensitiveFieldMarkers)

	// Connected systems from served HTML/JS.
	app.ConnectedSystems = extractConnectedSystems(resp.Body)

	// Redact any secrets that leaked into served content (fingerprints only),
	// dropping keys that are publishable by design. A Google/Firebase browser API
	// key (AIza…) and similar ship in every web bundle on purpose — flagging them
	// as leaked "production credentials" in a client report is a false positive.
	app.EmbeddedCredentials = dropPublishableCreds(Redact(resp.Body, "served content"))

	// Confidence: match the app to the client.
	app.Confidence = classifyConfidence(host, resp.Body, scope)

	return app
}

// publishableCredTypes are credential types that are public by design when they
// appear in served browser content (client-side keys). They are NOT secrets in
// that context, so the external scanner drops them to avoid false positives in
// the client report. (The endpoint scanner keeps them — a Firebase key sitting in
// a config file on a workstation is a different, real signal.)
var publishableCredTypes = map[string]bool{
	"google_api_key": true,
}

func dropPublishableCreds(creds []CredentialFingerprint) []CredentialFingerprint {
	out := creds[:0]
	for _, c := range creds {
		if !publishableCredTypes[c.Type] {
			out = append(out, c)
		}
	}
	return out
}

func platformOf(host string) string {
	for suf, name := range platformByHostSuffix {
		if strings.HasSuffix(host, suf) {
			return name
		}
	}
	return "web"
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractTitle(body string) string {
	m := titleRe.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func extractConnectedSystems(body string) []ConnectedSystem {
	var out []ConnectedSystem
	seen := make(map[string]bool)
	addSys := func(kind, id, ev string) {
		k := kind + "|" + id
		if id == "" || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, ConnectedSystem{Kind: kind, Identifier: id, Evidence: ev})
	}

	for _, p := range connectedSystemPatterns {
		for _, m := range p.re.FindAllString(body, -1) {
			addSys(p.kind, strings.ToLower(m), "matched in served content")
		}
	}
	for _, m := range oauthPattern.FindAllStringSubmatch(body, -1) {
		// m[1]=key, m[2]=value. Record as an integration signal; redact long secrets.
		val := m[2]
		if len(val) > 40 {
			val = val[:8] + "…"
		}
		addSys("oauth", strings.ToLower(m[1])+"="+val, "oauth parameter in content")
	}
	return out
}

func classifyConfidence(host, body string, scope Scope) string {
	lowerHost := strings.ToLower(host)
	lowerBody := strings.ToLower(body)

	// Corporate: the host is under an authorized domain, or a corporate domain
	// appears in the served content.
	for _, dom := range scope.AuthorizedDomains {
		d := strings.ToLower(dom)
		if strings.HasSuffix(lowerHost, "."+d) || lowerHost == d || strings.Contains(lowerBody, d) {
			return ConfidenceCorporate
		}
	}
	// Likely: a brand term appears in the host, title, or footer/copyright.
	for _, term := range scope.BrandTerms {
		t := strings.ToLower(strings.TrimSpace(term))
		if t == "" {
			continue
		}
		if strings.Contains(lowerHost, nonAlnum.ReplaceAllString(t, "")) || strings.Contains(lowerBody, t) {
			return ConfidenceLikely
		}
	}
	return ConfidenceUnknown
}

func containsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}
