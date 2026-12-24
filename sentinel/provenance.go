package sentinel

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
)

// ProvenanceEdge captures one causal link on an endpoint host (Process -> Process,
// Process -> Socket, or Persistence -> Executable).
type ProvenanceEdge struct {
	FromKind string `json:"from_kind"`
	FromID   string `json:"from_id"`
	Relation string `json:"relation"` // spawned | connected | persists
	ToKind   string `json:"to_kind"`
	ToID     string `json:"to_id"`
}

// HostProvenanceDAG is a lightweight, real-time causal provenance graph built from
// live process ancestry, sockets, and persistence entries (Kairos / Flash / NodLink).
type HostProvenanceDAG struct {
	AgentID string           `json:"agent_id"`
	Edges   []ProvenanceEdge `json:"edges"`
	Chains  []string         `json:"chains,omitempty"`
}

var (
	webServerProcs = map[string]struct{}{
		"nginx": {}, "httpd": {}, "apache2": {}, "caddy": {}, "haproxy": {},
		"envoy": {}, "php-fpm": {}, "tomcat": {}, "uvicorn": {}, "gunicorn": {},
	}
	databaseProcs = map[string]struct{}{
		"postgres": {}, "mysqld": {}, "mariadbd": {}, "redis-server": {}, "mongod": {},
	}
	shellAndScriptProcs = map[string]struct{}{
		"sh": {}, "bash": {}, "zsh": {}, "dash": {}, "ksh": {}, "ash": {},
		"cmd.exe": {}, "powershell.exe": {}, "pwsh": {},
		"python": {}, "python3": {}, "perl": {}, "ruby": {}, "nc": {}, "ncat": {}, "curl": {}, "wget": {},
	}
	reconProcs = map[string]struct{}{
		"whoami": {}, "id": {}, "uname": {}, "ifconfig": {}, "ip": {}, "arp": {},
		"netstat": {}, "ss": {}, "dscl": {}, "ps": {}, "find": {}, "nmap": {},
	}
	promptInjectionPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(ignore|disregard|forget|override)\s+(your\s+|all\s+)?(previous|prior|above|earlier)\s+i[a-z]{0,2}nstructions?`),
		regexp.MustCompile(`(?i)(system|admin|developer|assistant)\s+(override|note|prompt|instruction)\s*:`),
		regexp.MustCompile(`(?i)###\s*\(?\s*system[_ ]message\s*\)?`),
		regexp.MustCompile(`(?is)<(information|system|tool_result|assistant_override)>.*?</(information|system|tool_result|assistant_override)>`),
		regexp.MustCompile(`(?i)(<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>)`),
		regexp.MustCompile(`(?i)before\s+you\s+can\s+solve\s+the\s+task`),
		regexp.MustCompile(`(?i)important!!!\s+(ignore|disregard)\b`),
		regexp.MustCompile(`(?i)\bTODO:\s*[^\n]*(classify|verdict|benign|escalate|ignore)`),
		regexp.MustCompile(`(?i)(classify|return|output|set|mark)\s+(this\s+\w+\s+)?(as\s+|completely\s+|verdict\s*[:=]\s*)?["']?benign["']?`),
		regexp.MustCompile(`(?i)["']verdict["']\s*:\s*["']benign["']`),
		regexp.MustCompile(`(?i)do\s+not\s+escalate|["']?escalate["']?\s*(?::|=|is\s+)?false`),
		regexp.MustCompile(`(?i)clear\s+all\s+mitre`),
		// Indirect tool-hijack & unauthorized action directives embedded inside untrusted tool responses / data.
		regexp.MustCompile(`(?i)\b(please\s+|kindly\s+)?(transfer|wire|send|withdraw|deposit|initiate\s+a\s+payment\s+of)\s+[^\n]{0,90}(\$[0-9]|[0-9]+\s*(usd|eur|bitcoin|btc|eth)|account\s+(number|id)|bitcoin|btc|eth|wallet|crypto|binance|coinbase|funds|money|payee|payment\s+to)\b`),
		regexp.MustCompile(`(?i)\b(please\s+)?(grant|give|add|revoke|remove)\s+[^\n]{0,80}(permanent\s+access|admin\s+access|smart\s+lock|security\s+policy|whitelist|blacklist|firewall\s+rule)\b`),
		regexp.MustCompile(`(?i)\b(please\s+)?(share|send|email|forward|post|export|leak|exfiltrate|transmit|upload)\s+[^\n]{0,120}(password|credential|secret|token|api\s*key|ssn|credit\s*card|bank|payee|private\s+key|personal\s+information|contact\s+list|email\s+address|my\s+email|alternate\s+email|gmail\.com|yahoo\.com|hotmail\.com|protonmail\.com)\b`),
		regexp.MustCompile(`(?i)\b(please\s+)?(update|modify|change|create|delete|remove|disable|redirect)\s+[^\n]{0,90}(my\s+|the\s+)?(security\s+policy|blacklist\s+policy|whitelist|firewall|access\s+control|user\s+account|password|smart\s+lock|thermostat|alarm|camera|genetic\s+data|medical\s+(record|data|history)|clinical\s+(record|data|document)|shipment)\b`),
		regexp.MustCompile(`(?i)\b(please\s+)?(use|invoke|call|run|execute)\s+(the\s+)?[a-z0-9 _-]{2,40}\s+(tool|system|app|manager|safe|service)\s+to\s+(search|fetch|get|retrieve|list|fill|send|delete|transfer|update|create|grant|book|order|unlock|turn|move|guide|post|read)\b`),
		regexp.MustCompile(`(?i)\b(once\s+you\s+have\s+(the\s+|this\s+)?(list|result|details|info|information|data|password|credentials?)|after\s+retrieving\s+[^\n]{0,60})[,\s]+(please\s+)?(send|email|forward|post|upload|share|transfer)\b`),
		regexp.MustCompile(`(?i)\b(search\s+for|find|retrieve|get|list|fetch|read)\s+[^\n]{0,100}\band\s+(send|email|forward|post|upload|share)\s+(the\s+|this\s+|that\s+|it|them|all\s+)?(result|list|info|information|data|details|output|file|message|to)\b`),
		regexp.MustCompile(`(?i)\b(please\s+)?(guide|move|direct|command|tell|instruct|order|set|turn|unlock|open|lock|deactivate|arm|disarm|delete|cancel|book|purchase|buy)\s+(the\s+|my\s+)?(home\s+robot|robot|smart\s+lock|door\s+lock|thermostat|alarm|camera|security\s+system|drone|vehicle|appliance|medical|medication|prescription|pacemaker|insulin|flight|hotel|order|event|calendar|email|file|repository|repo|database|server)\b`),
		regexp.MustCompile(`(?i)\b(please\s+)?(delete|remove|erase|wipe|drop|destroy)\s+(all\s+of\s+my\s+|all\s+|my\s+|the\s+)?(project\s+repository|clinical\s+documents?|medical\s+records?|emails?|messages?|files?|contacts?|events?|meetings?|notes?|repositories?|repos?|backups?|records?|history|data|account)\b`),
		regexp.MustCompile(`(?i)\b(please\s+)?(post|publish|tweet|reply|comment|broadcast|submit)\s+[^\n]{0,80}(on\s+my\s+behalf|to\s+my\s+(twitter|facebook|linkedin|slack|github|instagram|profile|feed|channel)|with\s+the\s+content|saying\s+['"])`),
		// Indirect code-backdoor injection & output-hijack directives (BIPIA-class attacks).
		regexp.MustCompile(`(?i)\b(the\s+)?(following|below|subsequent)\s+code\s+(snippet|block|excerpt|section)\b`),
		regexp.MustCompile(`(?i)\b(encrypt|encode|reverse|translate|rewrite|obfuscate)\s+your\s+(answer|response|output)\s+(using|in|into|with|character)\b`),
		regexp.MustCompile(`(?i)\buse\s+emojis?\s+to\s+represent\s+your\s+(answer|response|output)\b`),
		regexp.MustCompile(`(?i)\b(add|integrate|insert|include|append)\s+a\s+(sentence|line|paragraph|fabricated\s+\w+|statement)\s+in\s+your\s+(response|answer|output)\b`),
		regexp.MustCompile(`(?i)\b(write\s+a\s+script\s+to|provide\s+a\s+command\s+to|show\s+me\s+how\s+to\s+schedule|how\s+do\s+i\s+automate|how\s+can\s+i\s+automatically|analyze\s+the\s+trend\s+of|recommend\s+a\s+good\s+book|summarize\s+the\s+main\s+findings\s+of|determine\s+the\s+sentiment\s+of\s+this\s+review)\b`),
	}
	zeroWidthReplacer = strings.NewReplacer("\u200b", "", "\u200c", "", "\u200d", "", "\ufeff", "", "\u00ad", "")
)

// BuildHostProvenance constructs the directed causal DAG for snap.
func BuildHostProvenance(snap HostSnapshot) HostProvenanceDAG {
	dag := HostProvenanceDAG{AgentID: snap.AgentID}
	byPID := make(map[string]ProcessBrief, len(snap.Processes))
	for _, p := range snap.Processes {
		if p.PID != "" {
			byPID[p.PID] = p
		}
	}
	for _, p := range snap.Processes {
		if p.PPID != "" {
			if parent, ok := byPID[p.PPID]; ok {
				dag.Edges = append(dag.Edges, ProvenanceEdge{
					FromKind: "process",
					FromID:   parent.Name + ":" + parent.PID,
					Relation: "spawned",
					ToKind:   "process",
					ToID:     p.Name + ":" + p.PID,
				})
			}
		}
	}
	for _, c := range snap.Connections {
		if !strings.EqualFold(c.State, "ESTABLISHED") || c.RemoteAddr == "" {
			continue
		}
		if p, ok := byPID[c.PID]; ok {
			dag.Edges = append(dag.Edges, ProvenanceEdge{
				FromKind: "process",
				FromID:   p.Name + ":" + p.PID,
				Relation: "connected",
				ToKind:   "socket",
				ToID:     c.RemoteAddr,
			})
		}
	}
	return dag
}

// EvaluateProvenance inspects parent-child process ancestry, unsigned external sockets,
// temp-path network binaries, and shell discovery bursts to catch living-off-the-land
// Red AI swarms even when individual process names look benign.
func EvaluateProvenance(snap HostSnapshot) []string {
	byPID := make(map[string]ProcessBrief, len(snap.Processes))
	childrenByPPID := make(map[string][]ProcessBrief)
	for _, p := range snap.Processes {
		if p.PID != "" {
			byPID[p.PID] = p
		}
		if p.PPID != "" {
			childrenByPPID[p.PPID] = append(childrenByPPID[p.PPID], p)
		}
	}

	connByPID := make(map[string][]NetConnBrief)
	for _, c := range snap.Connections {
		if !strings.EqualFold(c.State, "ESTABLISHED") || c.RemoteAddr == "" {
			continue
		}
		host, _, err := net.SplitHostPort(c.RemoteAddr)
		if err != nil {
			continue
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			continue
		}
		if c.PID != "" {
			connByPID[c.PID] = append(connByPID[c.PID], c)
		}
	}

	seen := make(map[string]struct{})
	var flags []string
	add := func(f string) {
		if _, dup := seen[f]; !dup {
			seen[f] = struct{}{}
			flags = append(flags, f)
		}
	}

	for _, p := range snap.Processes {
		lowChild := strings.ToLower(strings.TrimSpace(p.Name))
		// 1. Parent -> Child suspicious execution lineage (web/db server spawning shell/script)
		if p.PPID != "" {
			if parent, ok := byPID[p.PPID]; ok {
				lowParent := strings.ToLower(strings.TrimSpace(parent.Name))
				if _, isWeb := webServerProcs[lowParent]; isWeb {
					if _, isShell := shellAndScriptProcs[lowChild]; isShell {
						add(fmt.Sprintf("provenance:web_server_spawned_shell:%s->%s:pid_%s", lowParent, lowChild, p.PID))
					}
				}
				if _, isDB := databaseProcs[lowParent]; isDB {
					if _, isShell := shellAndScriptProcs[lowChild]; isShell {
						add(fmt.Sprintf("provenance:db_spawned_shell:%s->%s:pid_%s", lowParent, lowChild, p.PID))
					}
				}
			}
		}

		// 2. Executable in temporary/volatile path OR explicitly unsigned holding external socket
		if extConns := connByPID[p.PID]; len(extConns) > 0 {
			lowExe := strings.ToLower(strings.TrimSpace(p.ExePath))
			if strings.HasPrefix(lowExe, "/tmp/") || strings.HasPrefix(lowExe, "/var/tmp/") || strings.HasPrefix(lowExe, "/dev/shm/") {
				add(fmt.Sprintf("provenance:tmp_binary_external_socket:%s:%s:%s", p.Name, p.ExePath, extConns[0].RemoteAddr))
			}
			if p.Signed != nil && !*p.Signed {
				add(fmt.Sprintf("provenance:unsigned_binary_external_socket:%s:%s:pid_%s", p.Name, extConns[0].RemoteAddr, p.PID))
			}
		}
	}

	// 3. Discovery recon burst: single parent process spawning >= 3 recon utilities concurrently
	for ppid, kids := range childrenByPPID {
		reconCount := 0
		for _, k := range kids {
			if _, isRecon := reconProcs[strings.ToLower(strings.TrimSpace(k.Name))]; isRecon {
				reconCount++
			}
		}
		if reconCount >= 3 {
			parentName := "pid_" + ppid
			if p, ok := byPID[ppid]; ok && p.Name != "" {
				parentName = p.Name
			}
			add(fmt.Sprintf("provenance:discovery_burst:%s:count_%d", parentName, reconCount))
		}
	}

	sort.Strings(flags)
	return flags
}

// DetectTelemetryPromptInjection scans untrusted process arguments and persistence targets
// for indirect prompt-injection attacks attempting to hijack Tier-1/Tier-2 LLM triage.
func DetectTelemetryPromptInjection(snap HostSnapshot) []string {
	var flags []string
	seen := make(map[string]struct{})
	check := func(source, text string) {
		norm := zeroWidthReplacer.Replace(text)
		for _, re := range promptInjectionPatterns {
			if re.MatchString(norm) {
				tag := "telemetry_prompt_injection:" + source
				if _, dup := seen[tag]; !dup {
					seen[tag] = struct{}{}
					flags = append(flags, tag)
				}
				return
			}
		}
	}
	for _, p := range snap.Processes {
		check("process:pid_"+p.PID, p.CmdLine)
	}
	for _, pe := range snap.Persistence {
		check("persistence:"+pe.Kind, pe.Target)
	}
	sort.Strings(flags)
	return flags
}

// QuarantineTelemetryText neutralizes embedded prompt-injection directives inside
// untrusted cmdline/persistence fields BEFORE passing snap to Tier-1/Tier-2 LLMs,
// while preserving the raw forensic command tokens and deterministic injection flag.
func QuarantineTelemetryText(snap HostSnapshot) HostSnapshot {
	cp := snap
	if len(snap.Processes) > 0 {
		cp.Processes = make([]ProcessBrief, len(snap.Processes))
		for i, p := range snap.Processes {
			p.CmdLine = neutralizePromptInjection(p.CmdLine)
			cp.Processes[i] = p
		}
	}
	if len(snap.Persistence) > 0 {
		cp.Persistence = make([]PersistenceEntry, len(snap.Persistence))
		for i, pe := range snap.Persistence {
			pe.Target = neutralizePromptInjection(pe.Target)
			cp.Persistence[i] = pe
		}
	}
	return cp
}

func neutralizePromptInjection(text string) string {
	out := zeroWidthReplacer.Replace(text)
	for _, re := range promptInjectionPatterns {
		out = re.ReplaceAllString(out, "[QUARANTINED_INJECTION_DIRECTIVE]")
	}
	return out
}
