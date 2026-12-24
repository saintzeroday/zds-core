package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

const calderaOverviewURL = "http://127.0.0.1:8888/api/overview"
const calderaOverviewLimit = 4 << 20

type calderaAbility struct {
	Name        string `json:"name"`
	TechniqueID string `json:"technique_id"`
	Tactic      string `json:"tactic"`
}

type calderaOverview struct {
	SchemaVersion string           `json:"schema_version"`
	Server        string           `json:"server"`
	Abilities     []calderaAbility `json:"abilities"`
	Problem       string           `json:"problem"`
}

// The address is fixed to the machine running Core. Do not use proxy environment
// variables, follow redirects, forward client credentials, or permit mutations.
func calderaClient() *http.Client {
	return &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			Proxy:       nil,
			DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func fetchCalderaOverview(ctx context.Context, client *http.Client) (calderaOverview, error) {
	var value calderaOverview
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, calderaOverviewURL, nil)
	if err != nil {
		return value, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return value, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		return value, errors.New("caldera overview unavailable")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, calderaOverviewLimit+1))
	if err != nil || len(body) > calderaOverviewLimit {
		return value, errors.New("invalid caldera overview size")
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return calderaOverview{}, errors.New("invalid caldera overview")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return calderaOverview{}, errors.New("invalid caldera overview")
	}
	if value.SchemaVersion != "1.0" || len(value.Abilities) > 5000 || len(value.Problem) > 800 {
		return calderaOverview{}, errors.New("unsupported caldera overview")
	}
	switch value.Server {
	case "running", "stopped", "not installed", "unavailable":
	default:
		return calderaOverview{}, errors.New("invalid caldera state")
	}
	for _, ability := range value.Abilities {
		if len(ability.Name) > 800 || len(ability.TechniqueID) > 800 || len(ability.Tactic) > 800 {
			return calderaOverview{}, errors.New("invalid caldera ability")
		}
	}
	return value, nil
}

func (s *Server) handleCaldera(w http.ResponseWriter, r *http.Request) {
	client := calderaClient()
	defer client.CloseIdleConnections()
	overview, err := fetchCalderaOverview(r.Context(), client)
	data := map[string]interface{}{
		"Title": "CALDERA", "Nav": "caldera", "Connected": err == nil,
		"Server": overview.Server, "Abilities": overview.Abilities, "Job": s.calderaSnapshotFor(r),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-src http://127.0.0.1:8888")
	if renderErr := s.render(w, r, "caldera.html", data); renderErr != nil {
		log.Printf("caldera: render: %v", renderErr)
	}
}
