// Package connector imports findings from third-party security tools (Nessus,
// Nuclei, OpenVAS, and similar) and normalizes them into a single
// NormalizedFinding shape the rest of ZDS Core can ingest, dedupe, and store.
//
// The design is a registry of factories: each tool lives in its own subpackage
// (connector/nessus, connector/nuclei, connector/openvas) and calls Register in
// its init. Callers resolve a connector by name with Get, then call
// ImportFile(data, format) where format is a hint at the on-disk encoding (e.g.
// "jsonl" for Nuclei's line-delimited JSON, ".nessus" XML for Nessus). The
// connector owns parsing its own tool's quirks; this file owns only the
// interface, the normalized model, and the thread-safe registry.
//
// Entry points: Register (called by subpackages), Get, ListConnectors. The CLI
// wiring lives in cmd/connector.go.
//
// Where to look if it breaks: "unknown connector" → the subpackage's init
// Register did not run (check blank imports); a malformed-import error lives in
// the specific tool's ImportFile, not here.
package connector

import (
	"fmt"
	"sort"
	"sync"
)

// ConnectorType classifies connectors.
type ConnectorType string

const (
	TypeVulnScanner ConnectorType = "vuln_scanner"
	TypeAppSec      ConnectorType = "appsec"
	TypeCloud       ConnectorType = "cloud"
	TypeNetwork     ConnectorType = "network"
	TypeTicketing   ConnectorType = "ticketing"
)

// NormalizedFinding is the standard output from any connector import.
type NormalizedFinding struct {
	SourceTool  string // "nessus", "nuclei", "openvas"
	SourceID    string // tool-specific finding ID
	Title       string
	Description string
	Severity    string // "critical", "high", "medium", "low", "info"
	CVEID       string // CVE-YYYY-NNNNN if applicable
	CWEID       string
	CVSSScore   float64
	HostIP      string
	Hostname    string
	Port        int
	Protocol    string // "tcp", "udp"
	Service     string
	Evidence    string
	Remediation string
	References  []string
	RawOutput   string
}

// Connector imports security data from external tools.
type Connector interface {
	Name() string
	Type() ConnectorType
	// ImportFile parses tool output from file bytes and returns normalized findings.
	ImportFile(data []byte, format string) ([]NormalizedFinding, error)
}

// ConnectorFactory creates a Connector from config.
type ConnectorFactory func(config map[string]string) (Connector, error)

var (
	mu         sync.RWMutex
	connectors = map[string]ConnectorFactory{}
)

// Register adds a connector factory to the registry.
func Register(name string, factory ConnectorFactory) {
	mu.Lock()
	defer mu.Unlock()
	connectors[name] = factory
}

// Get creates a connector instance from the registry.
func Get(name string, config map[string]string) (Connector, error) {
	mu.RLock()
	factory, ok := connectors[name]
	mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown connector %q", name)
	}
	return factory(config)
}

// ListConnectors returns sorted names of all registered connectors.
func ListConnectors() []string {
	mu.RLock()
	defer mu.RUnlock()
	names := make([]string, 0, len(connectors))
	for name := range connectors {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
