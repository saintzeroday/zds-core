// build.go constructs an attack graph from stored assets and findings. It is
// the single graph builder shared by the CLI, the API, and the tier-0 report.
//
// Edges:
//   - network: every pair of assets on the same /24 within the same context
//   - credential: an asset with a credential-related finding gets a credential
//     reuse edge to each of its network neighbors
package attackpath

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/saintzeroday/zds-core/model"
)

// AssetSource is the subset of the store used to build a graph.
type AssetSource interface {
	ListAssets(context string, tenantID ...int64) ([]model.Asset, error)
	ListFindingsByAsset(assetID int64) ([]model.Finding, error)
}

// BuildGraph loads a tenant's internal and external assets and returns the
// attack graph plus the number of assets loaded. Assets whose findings fail
// to load are skipped.
func BuildGraph(src AssetSource, tenantID int64) (*Graph, int, error) {
	internalAssets, err := src.ListAssets("internal", tenantID)
	if err != nil {
		return nil, 0, fmt.Errorf("listing internal assets: %w", err)
	}
	externalAssets, err := src.ListAssets("external", tenantID)
	if err != nil {
		return nil, 0, fmt.Errorf("listing external assets: %w", err)
	}
	allAssets := append(internalAssets, externalAssets...)

	graph := NewGraph()
	var assets []model.Asset
	hasCred := make(map[string]bool)

	for _, a := range allAssets {
		nodeID := strconv.FormatInt(a.ID, 10)

		findings, err := src.ListFindingsByAsset(a.ID)
		if err != nil {
			continue
		}

		var services []string
		var vulns []string
		var tags []string

		for _, f := range findings {
			if f.Category == "port" && f.Service != "" {
				services = append(services, f.Service)
			}
			if f.CVEID != "" {
				vulns = append(vulns, f.CVEID)
			}
			lower := strings.ToLower(f.Title)
			if strings.Contains(lower, "credential") || strings.Contains(lower, "password") ||
				strings.Contains(lower, "kerberoast") || strings.Contains(lower, "ntlm") {
				hasCred[nodeID] = true
			}
		}

		if a.Tags != "" {
			tags = strings.Split(a.Tags, ",")
		}

		hostname := a.Hostname
		if hostname == "" {
			hostname = a.IPAddress
		}

		graph.AddNode(&AssetNode{
			ID:              nodeID,
			Hostname:        hostname,
			IPAddress:       a.IPAddress,
			NodeType:        NodeAsset,
			Services:        services,
			Tags:            tags,
			Criticality:     a.Criticality,
			InternetFacing:  a.IsInternetFacing,
			Vulnerabilities: vulns,
		})
		assets = append(assets, a)
	}

	// network edges: assets on the same /24 subnet, keys sorted so edge
	// order (and therefore path discovery order) is deterministic
	subnets := make(map[string][]string)
	for _, a := range assets {
		ip := net.ParseIP(a.IPAddress)
		if ip == nil {
			continue
		}
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		key := fmt.Sprintf("%s|%d.%d.%d.0/24", a.Context, ip4[0], ip4[1], ip4[2])
		subnets[key] = append(subnets[key], strconv.FormatInt(a.ID, 10))
	}
	keys := make([]string, 0, len(subnets))
	for k := range subnets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		nodeIDs := subnets[k]
		for i := 0; i < len(nodeIDs); i++ {
			for j := i + 1; j < len(nodeIDs); j++ {
				graph.AddEdge(&AssetEdge{
					SourceID:   nodeIDs[i],
					TargetID:   nodeIDs[j],
					EdgeType:   EdgeNetwork,
					Label:      "same subnet",
					Confidence: 0.9,
				})
				graph.AddEdge(&AssetEdge{
					SourceID:   nodeIDs[j],
					TargetID:   nodeIDs[i],
					EdgeType:   EdgeNetwork,
					Label:      "same subnet",
					Confidence: 0.9,
				})
			}
		}
	}

	// credential edges: assets with credential findings to their subnet neighbors
	for _, a := range assets {
		srcID := strconv.FormatInt(a.ID, 10)
		if !hasCred[srcID] {
			continue
		}
		for _, nb := range graph.Neighbors(srcID) {
			graph.AddEdge(&AssetEdge{
				SourceID:   srcID,
				TargetID:   nb.ID,
				EdgeType:   EdgeCredential,
				Label:      "credential reuse",
				Confidence: 0.7,
			})
		}
	}

	return graph, len(allAssets), nil
}
