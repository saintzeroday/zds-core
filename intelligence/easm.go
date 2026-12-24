package intelligence

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/easm"
)

// ProjectEASM snapshots selected existing facts. It does not discover, resolve,
// enrich, or infer ownership. The Core row remains the asset authority.
func ProjectEASM(a easm.ExternalAsset, imported time.Time) (Graph, string, error) {
	g := Graph{SourceAssetID: a.ID, Entities: []Entity{}, Relationships: []Relationship{}, Observations: []Observation{}, Evidence: []Evidence{}, Findings: []Finding{}, Audit: []AuditEvent{}}
	if a.ID <= 0 || a.TenantID <= 0 || len(a.ShodanData) > maxResponse {
		return g, "", ErrInvalid
	}
	// This deliberately excludes raw banners, arbitrary tags, and risk summaries.
	projection := struct {
		ID       int64     `json:"asset_id"`
		Type     string    `json:"type"`
		Value    string    `json:"value"`
		Hostname string    `json:"hostname"`
		IP       string    `json:"ip"`
		Port     int       `json:"port"`
		Protocol string    `json:"protocol"`
		Service  string    `json:"service"`
		Version  string    `json:"version"`
		Source   string    `json:"source"`
		LastSeen time.Time `json:"core_last_seen"`
	}{a.ID, a.Type, a.Value, a.Hostname, a.IPAddress, a.Port, a.Protocol, a.Service, a.Version, a.Source, a.LastSeen}
	for _, v := range []string{a.Type, a.Value, a.Hostname, a.IPAddress, a.Protocol, a.Service, a.Version, a.Source} {
		if len(v) > 512 {
			return g, "", ErrInvalid
		}
	}
	raw, err := json.Marshal(projection)
	if err != nil {
		return g, "", ErrInvalid
	}
	sourceHash := Hash(append(raw, []byte(Hash([]byte(a.ShodanData)))...))
	anchor := NewEntity("CoreAsset", strconv.FormatInt(a.ID, 10))
	anchor.Label = "EASM #" + anchor.Value
	r := Result{Evidence: NewEvidence("core-easm", "Selected Core EASM record", raw, nil, 0, false)}
	r.Evidence.RawState = "projection_hash_only"
	r.Entity(anchor)
	attrs := map[string]string{"source": a.Source, "core_last_seen": a.LastSeen.UTC().Format(time.RFC3339Nano)}
	var ip Entity
	address := a.IPAddress
	if address == "" && a.Type == easm.AssetIPAddress {
		address = a.Value
	}
	if address != "" {
		parsed, err := netip.ParseAddr(address)
		if err != nil || parsed.Zone() != "" {
			return g, "", ErrInvalid
		}
		ip = NewEntity("IPAddress", parsed.Unmap().String())
		r.Claim(anchor, "RECORDS_ADDRESS", ip, nil, "IMPORTED_RECORD", attrs)
	}
	host := a.Hostname
	if host == "" && a.Type == easm.AssetSubdomain {
		host = a.Value
	}
	if host != "" {
		name, err := Domain(host)
		if err != nil {
			return g, "", ErrInvalid
		}
		r.Claim(anchor, "RECORDS_HOSTNAME", NewEntity("Hostname", name), nil, "IMPORTED_RECORD", attrs)
		// Co-occurrence in an asset row is not proof of DNS resolution.
	}
	if a.Port != 0 {
		transport := strings.ToLower(a.Protocol)
		if a.Port < 1 || a.Port > 65535 || ip.ID == "" || (transport != "tcp" && transport != "udp") {
			return g, "", ErrInvalid
		}
		svc := NewEntity("Service", ip.Value+"/"+transport+"/"+strconv.Itoa(a.Port))
		svc.Label = strconv.Itoa(a.Port) + " / " + strings.ToUpper(transport)
		r.Claim(ip, "HOSTS", svc, nil, "IMPORTED_RECORD", attrs)
		if a.Service != "" {
			r.Claim(svc, "RUNS", NewEntity("Technology", a.Service), nil, "IMPORTED_RECORD", map[string]string{"version": a.Version})
		}
	}
	results := []Result{r}
	if a.ShodanData != "" {
		if ip.ID == "" {
			return g, "", ErrInvalid
		}
		sh, err := parseHost([]byte(a.ShodanData), ip, "shodan", false, false)
		if err != nil {
			return g, "", err
		}
		sh.Evidence.Source = "Shodan response previously saved by Core EASM"
		results = append(results, sh)
	}
	for _, result := range results {
		// Neither EASM last_seen nor this import proves original retrieval time.
		result.Evidence.RetrievedAt = time.Time{}
		result.Evidence.FreshUntil = time.Time{}
		result.Evidence.ImportedAt = imported.UTC()
		result.Evidence.ID = StableID(anchor.ID, result.Evidence.Provider, result.Evidence.Hash, ParserVersion)
		ids := map[string]string{}
		for i := range result.Observations {
			o := &result.Observations[i]
			b, _ := json.Marshal([]any{o.RelationshipID, o.ObservedAt, o.Attributes})
			id := StableID(result.Evidence.ID, string(b))
			ids[o.ID] = id
			o.ID, o.EvidenceID, o.RetrievedAt = id, result.Evidence.ID, time.Time{}
		}
		for i := range result.Findings {
			f := &result.Findings[i]
			f.ObservationID, f.EvidenceID = ids[f.ObservationID], result.Evidence.ID
			f.ID = StableID(f.ObservationID, f.CVE)
		}
		g.Entities = append(g.Entities, result.Entities...)
		g.Relationships = append(g.Relationships, result.Relationships...)
		g.Observations = append(g.Observations, result.Observations...)
		g.Evidence = append(g.Evidence, result.Evidence)
		g.Findings = append(g.Findings, result.Findings...)
	}
	g = Merge([]Graph{g})
	if len(g.Entities) > 300 || len(g.Observations) > 1500 {
		return Graph{}, "", ErrBudget
	}
	return g, sourceHash, nil
}

// Merge unions immutable snapshots by exact identity. Reimported evidence keeps
// its first import time, while changed claims remain separately attributable.
func Merge(graphs []Graph) Graph {
	out := Graph{Entities: []Entity{}, Relationships: []Relationship{}, Observations: []Observation{}, Evidence: []Evidence{}, Findings: []Finding{}, Audit: []AuditEvent{}, Snapshots: []SnapshotMeta{}}
	seen := map[string]bool{}
	add := func(kind, id string) bool {
		key := kind + id
		if seen[key] {
			return false
		}
		seen[key] = true
		return true
	}
	for _, g := range graphs {
		out.SourceAssetID = g.SourceAssetID
		out.Snapshots = append(out.Snapshots, g.Snapshots...)
		for _, v := range g.Entities {
			if add("e", v.ID) {
				out.Entities = append(out.Entities, v)
			}
		}
		for _, v := range g.Relationships {
			if add("r", v.ID) {
				out.Relationships = append(out.Relationships, v)
			}
		}
		for _, v := range g.Observations {
			if add("o", v.ID) {
				out.Observations = append(out.Observations, v)
			}
		}
		for _, v := range g.Evidence {
			if add("p", v.ID) {
				out.Evidence = append(out.Evidence, v)
			}
		}
		for _, v := range g.Findings {
			if add("f", v.ID) {
				out.Findings = append(out.Findings, v)
			}
		}
	}
	return out
}
