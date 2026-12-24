package web

import (
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"sort"
	"strings"
)

type networkFindingView struct {
	Title    string `json:"title"`
	Severity string `json:"severity"`
	CVE      string `json:"cve"`
}

type networkNodeView struct {
	ID       string               `json:"id"`
	Label    string               `json:"label"`
	IP       string               `json:"ip"`
	OS       string               `json:"os"`
	Context  string               `json:"context"`
	Subnet   string               `json:"subnet"`
	Severity string               `json:"severity"`
	Critical int                  `json:"critical"`
	High     int                  `json:"high"`
	Medium   int                  `json:"medium"`
	Low      int                  `json:"low"`
	Total    int                  `json:"total"`
	Ports    []string             `json:"ports"`
	Findings []networkFindingView `json:"findings"`
}

type networkEdgeView struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Kind  string `json:"kind"`
	Label string `json:"label"`
}

func subnetForIP(ip string) string {
	parts := strings.Split(strings.TrimSpace(ip), ".")
	if len(parts) == 4 {
		return parts[0] + "." + parts[1] + "." + parts[2] + ".0/24"
	}
	return "Local Segment"
}

// buildNetworkTopologyJSON builds a tenant-scoped network topology payload from
// real discovered assets, open ports, and findings for the interactive map.
func (s *Server) buildNetworkTopologyJSON(tid int64) (template.JS, int, int, int) {
	summaries, _ := s.db.ListAssetSummaries(tid, "")
	findings, _ := s.db.ListFindingsFiltered(tid, "", "", "", "")

	portsByIP := make(map[string]map[string]struct{})
	findingsByIP := make(map[string][]networkFindingView)
	for _, row := range findings {
		ip := row.AssetIP
		if row.Finding.Port > 0 {
			if portsByIP[ip] == nil {
				portsByIP[ip] = make(map[string]struct{})
			}
			label := fmt.Sprintf("%d/%s", row.Finding.Port, row.Finding.Service)
			if row.Finding.Service == "" {
				label = fmt.Sprintf("%d/tcp", row.Finding.Port)
			}
			portsByIP[ip][label] = struct{}{}
		}
		if len(findingsByIP[ip]) < 8 {
			findingsByIP[ip] = append(findingsByIP[ip], networkFindingView{
				Title:    row.Finding.Title,
				Severity: row.Finding.Severity,
				CVE:      row.Finding.CVEID,
			})
		}
	}

	nodes := make([]networkNodeView, 0, len(summaries))
	subnetSet := make(map[string]struct{})
	extCount := 0
	critHosts := 0
	for _, a := range summaries {
		label := a.Hostname
		if label == "" {
			label = a.IPAddress
		}
		sev := "nominal"
		if a.Critical > 0 {
			sev = "critical"
			critHosts++
		} else if a.High > 0 {
			sev = "high"
		} else if a.Medium > 0 {
			sev = "medium"
		}
		if a.Context == "external" {
			extCount++
		}
		sn := subnetForIP(a.IPAddress)
		if a.Context != "external" {
			subnetSet[sn] = struct{}{}
		}
		ports := make([]string, 0, len(portsByIP[a.IPAddress]))
		for p := range portsByIP[a.IPAddress] {
			ports = append(ports, p)
		}
		sort.Strings(ports)

		nodes = append(nodes, networkNodeView{
			ID:       a.IPAddress,
			Label:    label,
			IP:       a.IPAddress,
			OS:       a.OSFamily,
			Context:  a.Context,
			Subnet:   sn,
			Severity: sev,
			Critical: a.Critical,
			High:     a.High,
			Medium:   a.Medium,
			Low:      a.Low,
			Total:    a.Total,
			Ports:    ports,
			Findings: findingsByIP[a.IPAddress],
		})
	}
	// Highest risk nodes first so initial inspector highlights the hottest host
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Critical != nodes[j].Critical {
			return nodes[i].Critical > nodes[j].Critical
		}
		if nodes[i].Total != nodes[j].Total {
			return nodes[i].Total > nodes[j].Total
		}
		return nodes[i].IP < nodes[j].IP
	})

	subnets := make([]string, 0, len(subnetSet))
	for sn := range subnetSet {
		subnets = append(subnets, sn)
	}
	sort.Strings(subnets)

	raw := `{"nodes":[],"edges":[],"subnets":[]}`
	if b, err := json.Marshal(struct {
		Nodes   []networkNodeView `json:"nodes"`
		Edges   []networkEdgeView `json:"edges"`
		Subnets []string          `json:"subnets"`
	}{
		Nodes:   nodes,
		Edges:   []networkEdgeView{},
		Subnets: subnets,
	}); err == nil {
		raw = strings.ReplaceAll(string(b), "</", `<\/`)
	}
	return template.JS(raw), len(nodes), len(subnets), critHosts
}

func (s *Server) handleNetworkMap(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)
	mapJSON, hostCount, subnetCount, critHosts := s.buildNetworkTopologyJSON(tid)

	data := map[string]interface{}{
		"Title":          "Network Map",
		"Nav":            "network_map",
		"NetworkMapJSON": mapJSON,
		"HostCount":      hostCount,
		"SubnetCount":    subnetCount,
		"CriticalHosts":  critHosts,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "network_map.html", data); err != nil {
		log.Printf("network_map: render: %v", err)
	}
}
