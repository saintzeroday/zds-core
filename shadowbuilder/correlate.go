package shadowbuilder

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// nonAlnum strips everything but letters and digits for fuzzy name matching.
var nonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

// vibePlatformSuffixes are stripped from hostnames so that an app's project
// slug (e.g. "acme-crm" in acme-crm.replit.app) becomes a correlatable key that
// can match a self-reported "Acme CRM".
var vibePlatformSuffixes = []string{
	".replit.app", ".lovable.app", ".vercel.app", ".streamlit.app",
	".bubbleapps.io", ".glitch.me", ".retool.com", ".softr.app",
	".netlify.app", ".onrender.com", ".herokuapp.com", ".web.app",
}

// matchKeys returns the set of normalized signals by which an app can be
// correlated to another. Two apps that share ANY key are treated as the same
// logical app. Keys are derived so that signals from different sources converge:
// a URL's project slug, a filesystem app name, and a self-reported name all
// normalize to the same token.
func matchKeys(app *ShadowApp) []string {
	keys := make(map[string]bool)

	add := func(k string) {
		k = nonAlnum.ReplaceAllString(strings.ToLower(k), "")
		if len(k) >= 4 { // ignore weak/short tokens that cause false merges
			keys["n:"+k] = true
		}
	}

	if app.URL != "" {
		if u, err := url.Parse(app.URL); err == nil && u.Host != "" {
			host := strings.ToLower(u.Hostname())
			keys["h:"+host] = true // exact host is a strong key
			slug := projectSlug(host)
			if slug != "" {
				add(slug)
			}
		}
	}
	if app.Host != "" {
		keys["h:"+strings.ToLower(app.Host)] = true
	}
	if app.Name != "" {
		add(app.Name)
	}

	out := make([]string, 0, len(keys))
	for k := range keys {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// projectSlug extracts the project portion of a known vibe-coding host. For
// "acme-crm.replit.app" it returns "acme-crm"; for an unrecognized host it
// returns the left-most label if there's a subdomain, else "".
func projectSlug(host string) string {
	for _, suf := range vibePlatformSuffixes {
		if strings.HasSuffix(host, suf) {
			return strings.TrimSuffix(host, suf)
		}
	}
	// Generic: take the left-most label of a multi-label host.
	labels := strings.Split(host, ".")
	if len(labels) >= 3 {
		return labels[0]
	}
	return ""
}

// Correlate assigns a stable CorrelationID to each app, grouping records that
// share any match key (across sources) into one logical app via union-find. The
// CorrelationID is the lexicographically smallest match key in the group, so it
// is deterministic and stable run-over-run as long as the underlying signals
// persist. Apps with no usable key get a self-correlation keyed on their source
// and location so they remain individually tracked.
func Correlate(apps []*ShadowApp) {
	n := len(apps)
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[rb] = ra
		}
	}

	// Map each match key to the first app index that owns it; union on collision.
	keyOwner := make(map[string]int)
	appKeys := make([][]string, n)
	for i, app := range apps {
		appKeys[i] = matchKeys(app)
		for _, k := range appKeys[i] {
			if owner, ok := keyOwner[k]; ok {
				union(owner, i)
			} else {
				keyOwner[k] = i
			}
		}
	}

	// For each connected group, choose the smallest key across all members as
	// the canonical CorrelationID.
	groupKey := make(map[int]string)
	for i := range apps {
		root := find(i)
		cand := canonicalKey(apps[i], appKeys[i])
		if existing, ok := groupKey[root]; !ok || cand < existing {
			groupKey[root] = cand
		}
	}
	for i := range apps {
		apps[i].CorrelationID = groupKey[find(i)]
	}
}

// canonicalKey returns the best stable identifier for an app: its smallest match
// key, or a source-scoped fallback when the app has no shareable signal.
func canonicalKey(app *ShadowApp, keys []string) string {
	if len(keys) > 0 {
		return "corr:" + keys[0]
	}
	loc := app.URL
	if loc == "" {
		loc = app.Host + app.Path
	}
	if loc == "" {
		loc = app.Submitter + "/" + app.Name
	}
	return "corr:" + app.Source + ":" + strings.ToLower(loc)
}

// Merge collapses a correlated group of ShadowApp records into one unified view
// for the dashboard. It takes the highest-confidence identity, unions connected
// systems and credential fingerprints (deduped by hash), keeps the worst auth
// posture and reachability, ORs the sensitive-surface flag, and recomputes risk
// under the supplied weights. The merged record's Source lists all contributing
// sources joined by '+'. The input slice is not modified.
func Merge(group []*ShadowApp, w RiskWeights) *ShadowApp {
	if len(group) == 0 {
		return nil
	}
	merged := &ShadowApp{
		TenantID:       group[0].TenantID,
		CorrelationID:  group[0].CorrelationID,
		LifecycleState: group[0].LifecycleState,
		FirstSeen:      group[0].FirstSeen,
		LastSeen:       group[0].LastSeen,
		Reachability:   ReachUnknown,
		AuthPosture:    AuthUnknown,
	}

	sources := make(map[string]bool)
	credByHash := make(map[string]CredentialFingerprint)
	sysSeen := make(map[string]bool)

	for _, a := range group {
		sources[a.Source] = true

		// Strongest identity wins.
		if confidenceRank(a.Confidence) > confidenceRank(merged.Confidence) {
			merged.Confidence = a.Confidence
		}
		if merged.Name == "" {
			merged.Name = a.Name
		}
		if a.URL != "" {
			merged.URL = a.URL
		}
		if a.Host != "" {
			merged.Host, merged.Path = a.Host, a.Path
		}
		if a.Submitter != "" {
			merged.Submitter = a.Submitter
		}
		if merged.Platform == "" {
			merged.Platform = a.Platform
		}
		if merged.Runtime == "" {
			merged.Runtime = a.Runtime
		}
		if merged.Owner == "" {
			merged.Owner = a.Owner
		}

		// Worst-case posture across sources.
		if reachRank(a.Reachability) > reachRank(merged.Reachability) {
			merged.Reachability = a.Reachability
		}
		if authRank(a.AuthPosture) > authRank(merged.AuthPosture) {
			merged.AuthPosture = a.AuthPosture
		}
		merged.SensitiveSurface = merged.SensitiveSurface || a.SensitiveSurface

		// A governance disposition on any record sticks to the merged view.
		if isDisposition(a.LifecycleState) {
			merged.LifecycleState = a.LifecycleState
		}

		for _, c := range a.ConnectedSystems {
			k := c.Kind + "|" + c.Identifier
			if !sysSeen[k] {
				sysSeen[k] = true
				merged.ConnectedSystems = append(merged.ConnectedSystems, c)
			}
		}
		for _, fp := range a.EmbeddedCredentials {
			if _, ok := credByHash[fp.Hash]; !ok {
				credByHash[fp.Hash] = fp
				merged.EmbeddedCredentials = append(merged.EmbeddedCredentials, fp)
			}
		}

		if a.FirstSeen.Before(merged.FirstSeen) {
			merged.FirstSeen = a.FirstSeen
		}
		if a.LastSeen.After(merged.LastSeen) {
			merged.LastSeen = a.LastSeen
		}
	}

	merged.Source = joinSources(sources)
	w.Score(merged)
	return merged
}

func confidenceRank(c string) int {
	switch c {
	case ConfidenceCorporate:
		return 3
	case ConfidenceLikely:
		return 2
	case ConfidenceUnknown:
		return 1
	}
	return 0
}

func reachRank(r string) int {
	switch r {
	case ReachReachable:
		return 3
	case ReachUnreachable:
		return 2
	case ReachNotApplicable:
		return 1
	}
	return 0
}

func authRank(a string) int {
	switch a {
	case AuthDefaultAdmin:
		return 3
	case AuthOpen:
		return 2
	case AuthLoginWall:
		return 1
	}
	return 0
}

func isDisposition(state string) bool {
	switch state {
	case LifecycleAccepted, LifecycleSanctioned, LifecycleDecommissioned:
		return true
	}
	return false
}

func joinSources(set map[string]bool) string {
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return strings.Join(out, "+")
}
