package web

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	globalIntelBaseURL     = "http://127.0.0.1:8789"
	globalIntelHealthURL   = globalIntelBaseURL + "/healthz"
	globalIntelHealthLimit = 64 << 10
)

type globalIntelHealth struct {
	Status        string `json:"status"`
	SchemaVersion string `json:"schema_version"`
	GlobalIntel   string `json:"global_intel"`
}

// globalIntelClient connects strictly to the loopback SignalHunter console
// running alongside ZDS Core. No proxy env vars, redirects, or forwarded creds.
func globalIntelClient() *http.Client {
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy:       nil,
			DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func fetchGlobalIntelHealth(ctx context.Context, client *http.Client) (globalIntelHealth, error) {
	var value globalIntelHealth
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, globalIntelHealthURL, nil)
	if err != nil {
		return value, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return value, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		return value, errors.New("global intel health unavailable")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, globalIntelHealthLimit+1))
	if err != nil || len(body) > globalIntelHealthLimit {
		return value, errors.New("invalid global intel health size")
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return globalIntelHealth{}, errors.New("invalid global intel health payload")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return globalIntelHealth{}, errors.New("invalid global intel health payload")
	}
	if value.Status != "serving" {
		return globalIntelHealth{}, errors.New("global intel service not ready")
	}
	return value, nil
}

// globalIntelFrameTarget maps a query mode to a fixed loopback SignalHunter URL.
// User input is never interpolated into the returned URL.
func globalIntelFrameTarget(mode string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "2d", "map":
		return "2d", globalIntelBaseURL + "/?view=map&map=2d"
	case "ascii":
		return "ascii", globalIntelBaseURL + "/?view=map&map=ascii"
	case "matrix":
		return "matrix", globalIntelBaseURL + "/?view=matrix"
	case "graph":
		return "graph", globalIntelBaseURL + "/?view=graph"
	case "briefs":
		return "briefs", globalIntelBaseURL + "/?view=briefs"
	case "exposure":
		return "exposure", globalIntelBaseURL + "/?view=exposure"
	case "remediation":
		return "remediation", globalIntelBaseURL + "/?view=remediation"
	default:
		return "globe", globalIntelBaseURL + "/?view=map&map=globe"
	}
}

func (s *Server) handleGlobalIntel(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)
	client := globalIntelClient()
	defer client.CloseIdleConnections()
	health, err := fetchGlobalIntelHealth(r.Context(), client)
	mode, frameURL := globalIntelFrameTarget(r.URL.Query().Get("mode"))

	topAssets, _ := s.db.TopAssetsByFindings(tid, 8)
	findings, _ := s.db.ListFindingsFiltered(tid, "", "", "", "")
	iocs, _ := s.db.SearchThreatIOCs(tid, "", "", "", true, 25)
	feeds, _ := s.db.ListThreatFeeds(tid)

	type intelAsset struct {
		IP       string `json:"ip"`
		Hostname string `json:"hostname"`
		Context  string `json:"context"`
		Critical int    `json:"critical"`
		High     int    `json:"high"`
		Total    int    `json:"total"`
	}
	assetsPayload := make([]intelAsset, 0, len(topAssets))
	for _, a := range topAssets {
		assetsPayload = append(assetsPayload, intelAsset{
			IP:       a.IPAddress,
			Hostname: a.Hostname,
			Context:  a.Context,
			Critical: a.Critical,
			High:     a.High,
			Total:    a.Total,
		})
	}
	if len(findings) > 12 {
		findings = findings[:12]
	}

	type intelIOC struct {
		Value      string `json:"value"`
		Type       string `json:"type"`
		Source     string `json:"source"`
		Severity   string `json:"severity"`
		Confidence int    `json:"confidence"`
	}
	iocsPayload := make([]intelIOC, 0, len(iocs))
	for _, ioc := range iocs {
		sev := strings.ToLower(strings.TrimSpace(ioc.Severity))
		if sev == "" {
			sev = "high"
			if ioc.Confidence >= 85 {
				sev = "critical"
			} else if ioc.Confidence > 0 && ioc.Confidence < 50 {
				sev = "medium"
			}
		}
		iocsPayload = append(iocsPayload, intelIOC{
			Value:      ioc.Value,
			Type:       ioc.IOCType,
			Source:     ioc.Source,
			Severity:   sev,
			Confidence: int(ioc.Confidence),
		})
	}

	intelJSON := `{"mode":"globe","assets":[],"iocs":[]}`
	if b, mErr := json.Marshal(struct {
		Mode   string       `json:"mode"`
		Assets []intelAsset `json:"assets"`
		IOCs   []intelIOC   `json:"iocs"`
	}{Mode: mode, Assets: assetsPayload, IOCs: iocsPayload}); mErr == nil {
		intelJSON = strings.ReplaceAll(string(b), "</", `<\/`)
	}

	data := map[string]interface{}{
		"Title":         "Global Threat Map & Visual Intel",
		"Nav":           "global_intel",
		"Connected":     err == nil,
		"Status":        health.Status,
		"Mode":          mode,
		"FrameURL":      frameURL,
		"DirectURL":     globalIntelBaseURL + "/",
		"Findings":      findings,
		"IOCs":          iocs,
		"FeedCount":     len(feeds),
		"AssetCount":    len(topAssets),
		"IntelDataJSON": template.JS(intelJSON),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-src "+globalIntelBaseURL)
	if renderErr := s.render(w, r, "global_intel.html", data); renderErr != nil {
		log.Printf("global_intel: render: %v", renderErr)
	}
}
