package execution

import (
	"strings"
	"testing"
)

func TestStagingImportAuthority(t *testing.T) {
	policy := Policy{Version: "staging-import-v1", TenantID: 1, TaskID: "staging-connectors", Backend: "local-import", Images: []string{"sha256:" + strings.Repeat("a", 64)}, Max: DefaultLimits(), Validation: []Validation{{Name: "parse", Command: Command{Argv: []string{"parse"}}}}, ImportNames: []string{"staging-nmap", "staging-network-assurance"}}
	g, e := NewGuardian(policy)
	if e != nil {
		t.Fatal(e)
	}
	policy.ImportNames[0] = "untrusted"
	for _, tc := range []struct {
		name               string
		tenant             int64
		task, kind, target string
		command            []string
		want               Outcome
	}{
		{"nmap", 1, "staging-connectors", "connector.import", "staging-nmap", nil, Allow},
		{"network", 1, "staging-connectors", "connector.import", "staging-network-assurance", nil, Allow},
		{"wrong tenant", 2, "staging-connectors", "connector.import", "staging-nmap", nil, Deny},
		{"wrong task", 1, "other", "connector.import", "staging-nmap", nil, Deny},
		{"wrong connector", 1, "staging-connectors", "connector.import", "external", nil, Deny},
		{"command injection", 1, "staging-connectors", "connector.import", "staging-nmap", []string{"sh"}, Deny},
		{"execute forbidden", 1, "staging-connectors", "execute", "staging-nmap", nil, Deny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := g.Decide(ActionRequest{TenantID: tc.tenant, TaskID: tc.task, Kind: tc.kind, Target: tc.target, Command: Command{Argv: tc.command}})
			if d.Outcome != tc.want {
				t.Fatalf("got%v want%v", d, tc.want)
			}
		})
	}
	for _, mut := range []func(*Policy){func(p *Policy) { p.Shell = true }, func(p *Policy) { p.Backend = "other" }, func(p *Policy) { p.ImportNames = nil }, func(p *Policy) { p.ImportNames = []string{"staging-nmap", "staging-nmap"} }} {
		p := policy
		p.ImportNames = []string{"staging-nmap"}
		mut(&p)
		if _, e := NewGuardian(p); e == nil {
			t.Fatal("invalid policy accepted")
		}
	}
}
