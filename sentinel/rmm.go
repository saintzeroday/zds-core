package sentinel

import (
	"fmt"
	"strings"
)

// knownRMMTools lists commercial and open-source remote monitoring/management
// tools commonly abused by ransomware and initial-access operators.
var knownRMMTools = []string{
	"meshagent",
	"zohoassist",
	"tacticalrmm",
	"simplehelp",
	"rustdesk",
	"screenconnect",
	"anydesk",
	"splashtop",
	"action1",
	"syncro",
	"pdqconnect",
	"atera",
	"ultraviewer",
	"superops",
	"teamviewer",
	"logmein",
}

// EvaluateRMMAllowlist checks running processes in snap against an
// organization's approved RMM tool names (case-insensitive substring match).
// Any recognized RMM tool not present in allowed produces an explicit flag.
func EvaluateRMMAllowlist(snap HostSnapshot, allowed []string) []string {
	allowSet := make(map[string]bool, len(allowed))
	for _, a := range allowed {
		n := strings.ToLower(strings.TrimSpace(a))
		if n != "" {
			allowSet[n] = true
		}
	}

	seen := make(map[string]bool)
	var flags []string
	for _, proc := range snap.Processes {
		combined := strings.ToLower(proc.Name + " " + proc.CmdLine)
		for _, tool := range knownRMMTools {
			if !strings.Contains(combined, tool) {
				continue
			}
			if allowSet[tool] {
				continue
			}
			flag := fmt.Sprintf("unapproved_rmm:%s:pid=%s", tool, proc.PID)
			if !seen[flag] {
				seen[flag] = true
				flags = append(flags, flag)
			}
		}
	}
	return flags
}
