// Package redteam tracks offensive testing and MITRE ATT&CK detection
// coverage. It models pentest/red-team Engagements and their PentestFindings
// (imported from CSV/JSON or Atomic Red Team output via import.go), plus
// AttackCoverage — per-technique tested/detected/blocked state. The ATT&CK
// reference data lives here: DefaultTechniques (this file) is the technique
// catalog, DefaultActors (actors.go) maps known ThreatActors to the techniques
// they use, and CoverageHeatMap/OverallCoverage summarize coverage by tactic.
// coverage.go closes the loop with detection: DetectionGaps cross-references
// AttackCoverage against the detection package's rule MITRE IDs (passed in as
// RuleMitreIDs) to find techniques — especially actor-used ones — that have no
// matching rule, and ActorDetectionScore rates how well a given actor is
// covered. Note gap-matching falls back to the parent technique (T1059.001 →
// T1059); if a gap looks wrong, check that string handling in coverage.go.
package redteam

const (
	TacticReconnaissance      = "reconnaissance"
	TacticResourceDevelopment = "resource_development"
	TacticInitialAccess       = "initial_access"
	TacticExecution           = "execution"
	TacticPersistence         = "persistence"
	TacticPrivilegeEscalation = "privilege_escalation"
	TacticDefenseEvasion      = "defense_evasion"
	TacticCredentialAccess    = "credential_access"
	TacticDiscovery           = "discovery"
	TacticLateralMovement     = "lateral_movement"
	TacticCollection          = "collection"
	TacticCommandAndControl   = "command_and_control"
	TacticExfiltration        = "exfiltration"
	TacticImpact              = "impact"
)

// TacticCoverage summarizes coverage for a single tactic.
type TacticCoverage struct {
	Tactic          string  `json:"tactic"`
	Total           int     `json:"total"`
	Tested          int     `json:"tested"`
	Detected        int     `json:"detected"`
	Blocked         int     `json:"blocked"`
	CoveragePercent float64 `json:"coverage_percent"`
}

// TacticNames returns all 14 MITRE ATT&CK tactics in kill-chain order.
func TacticNames() []string {
	return []string{
		TacticReconnaissance,
		TacticResourceDevelopment,
		TacticInitialAccess,
		TacticExecution,
		TacticPersistence,
		TacticPrivilegeEscalation,
		TacticDefenseEvasion,
		TacticCredentialAccess,
		TacticDiscovery,
		TacticLateralMovement,
		TacticCollection,
		TacticCommandAndControl,
		TacticExfiltration,
		TacticImpact,
	}
}

// DefaultTechniques returns ~70 commonly tested ATT&CK techniques.
func DefaultTechniques() []AttackCoverage {
	return []AttackCoverage{
		// Reconnaissance
		{TechniqueID: "T1595", TechniqueName: "Active Scanning", Tactic: TacticReconnaissance},
		{TechniqueID: "T1592", TechniqueName: "Gather Victim Host Information", Tactic: TacticReconnaissance},

		// Resource Development
		{TechniqueID: "T1583", TechniqueName: "Acquire Infrastructure", Tactic: TacticResourceDevelopment},
		{TechniqueID: "T1588", TechniqueName: "Obtain Capabilities", Tactic: TacticResourceDevelopment},

		// Initial Access
		{TechniqueID: "T1078", TechniqueName: "Valid Accounts", Tactic: TacticInitialAccess},
		{TechniqueID: "T1566", TechniqueName: "Phishing", Tactic: TacticInitialAccess},
		{TechniqueID: "T1190", TechniqueName: "Exploit Public-Facing Application", Tactic: TacticInitialAccess},
		{TechniqueID: "T1566.001", TechniqueName: "Spearphishing Attachment", Tactic: TacticInitialAccess},
		{TechniqueID: "T1566.002", TechniqueName: "Spearphishing Link", Tactic: TacticInitialAccess},
		{TechniqueID: "T1195.002", TechniqueName: "Compromise Software Supply Chain", Tactic: TacticInitialAccess},

		// Execution
		{TechniqueID: "T1059", TechniqueName: "Command and Scripting Interpreter", Tactic: TacticExecution},
		{TechniqueID: "T1203", TechniqueName: "Exploitation for Client Execution", Tactic: TacticExecution},
		{TechniqueID: "T1059.001", TechniqueName: "PowerShell", Tactic: TacticExecution},
		{TechniqueID: "T1059.003", TechniqueName: "Windows Command Shell", Tactic: TacticExecution},
		{TechniqueID: "T1059.005", TechniqueName: "Visual Basic", Tactic: TacticExecution},
		{TechniqueID: "T1059.007", TechniqueName: "JavaScript", Tactic: TacticExecution},
		{TechniqueID: "T1047", TechniqueName: "Windows Management Instrumentation", Tactic: TacticExecution},

		// Persistence
		{TechniqueID: "T1053", TechniqueName: "Scheduled Task/Job", Tactic: TacticPersistence},
		{TechniqueID: "T1547", TechniqueName: "Boot or Logon Autostart Execution", Tactic: TacticPersistence},
		{TechniqueID: "T1136", TechniqueName: "Create Account", Tactic: TacticPersistence},
		{TechniqueID: "T1053.005", TechniqueName: "Scheduled Task", Tactic: TacticPersistence},
		{TechniqueID: "T1547.001", TechniqueName: "Registry Run Keys / Startup Folder", Tactic: TacticPersistence},
		{TechniqueID: "T1546.003", TechniqueName: "WMI Event Subscription", Tactic: TacticPersistence},
		{TechniqueID: "T1543.003", TechniqueName: "Windows Service", Tactic: TacticPersistence},
		{TechniqueID: "T1197", TechniqueName: "BITS Jobs", Tactic: TacticPersistence},

		// Privilege Escalation
		{TechniqueID: "T1548", TechniqueName: "Abuse Elevation Control Mechanism", Tactic: TacticPrivilegeEscalation},
		{TechniqueID: "T1068", TechniqueName: "Exploitation for Privilege Escalation", Tactic: TacticPrivilegeEscalation},
		{TechniqueID: "T1548.002", TechniqueName: "Bypass User Account Control", Tactic: TacticPrivilegeEscalation},
		{TechniqueID: "T1134.001", TechniqueName: "Token Impersonation/Theft", Tactic: TacticPrivilegeEscalation},

		// Defense Evasion
		{TechniqueID: "T1070", TechniqueName: "Indicator Removal", Tactic: TacticDefenseEvasion},
		{TechniqueID: "T1027", TechniqueName: "Obfuscated Files or Information", Tactic: TacticDefenseEvasion},
		{TechniqueID: "T1562", TechniqueName: "Impair Defenses", Tactic: TacticDefenseEvasion},
		{TechniqueID: "T1562.001", TechniqueName: "Disable or Modify Tools", Tactic: TacticDefenseEvasion},
		{TechniqueID: "T1562.004", TechniqueName: "Disable or Modify System Firewall", Tactic: TacticDefenseEvasion},
		{TechniqueID: "T1562.006", TechniqueName: "Indicator Blocking", Tactic: TacticDefenseEvasion},
		{TechniqueID: "T1218.005", TechniqueName: "Mshta", Tactic: TacticDefenseEvasion},
		{TechniqueID: "T1218.010", TechniqueName: "Regsvr32", Tactic: TacticDefenseEvasion},
		{TechniqueID: "T1218.011", TechniqueName: "Rundll32", Tactic: TacticDefenseEvasion},
		{TechniqueID: "T1574.002", TechniqueName: "DLL Side-Loading", Tactic: TacticDefenseEvasion},
		{TechniqueID: "T1055.001", TechniqueName: "Dynamic-link Library Injection", Tactic: TacticDefenseEvasion},
		{TechniqueID: "T1055.012", TechniqueName: "Process Hollowing", Tactic: TacticDefenseEvasion},
		{TechniqueID: "T1070.001", TechniqueName: "Clear Windows Event Logs", Tactic: TacticDefenseEvasion},

		// Credential Access
		{TechniqueID: "T1003", TechniqueName: "OS Credential Dumping", Tactic: TacticCredentialAccess},
		{TechniqueID: "T1110", TechniqueName: "Brute Force", Tactic: TacticCredentialAccess},
		{TechniqueID: "T1558", TechniqueName: "Steal or Forge Kerberos Tickets", Tactic: TacticCredentialAccess},
		{TechniqueID: "T1003.001", TechniqueName: "LSASS Memory", Tactic: TacticCredentialAccess},
		{TechniqueID: "T1003.002", TechniqueName: "Security Account Manager", Tactic: TacticCredentialAccess},
		{TechniqueID: "T1003.006", TechniqueName: "DCSync", Tactic: TacticCredentialAccess},
		{TechniqueID: "T1558.001", TechniqueName: "Golden Ticket", Tactic: TacticCredentialAccess},
		{TechniqueID: "T1558.003", TechniqueName: "Kerberoasting", Tactic: TacticCredentialAccess},
		{TechniqueID: "T1558.004", TechniqueName: "AS-REP Roasting", Tactic: TacticCredentialAccess},
		{TechniqueID: "T1557.001", TechniqueName: "LLMNR/NBT-NS Poisoning and SMB Relay", Tactic: TacticCredentialAccess},
		{TechniqueID: "T1110.001", TechniqueName: "Password Guessing", Tactic: TacticCredentialAccess},
		{TechniqueID: "T1110.003", TechniqueName: "Password Spraying", Tactic: TacticCredentialAccess},

		// Discovery
		{TechniqueID: "T1082", TechniqueName: "System Information Discovery", Tactic: TacticDiscovery},
		{TechniqueID: "T1087", TechniqueName: "Account Discovery", Tactic: TacticDiscovery},
		{TechniqueID: "T1135", TechniqueName: "Network Share Discovery", Tactic: TacticDiscovery},
		{TechniqueID: "T1482", TechniqueName: "Domain Trust Discovery", Tactic: TacticDiscovery},
		{TechniqueID: "T1087.002", TechniqueName: "Domain Account", Tactic: TacticDiscovery},
		{TechniqueID: "T1069.002", TechniqueName: "Domain Groups", Tactic: TacticDiscovery},
		{TechniqueID: "T1083", TechniqueName: "File and Directory Discovery", Tactic: TacticDiscovery},
		{TechniqueID: "T1016", TechniqueName: "System Network Configuration Discovery", Tactic: TacticDiscovery},

		// Lateral Movement
		{TechniqueID: "T1021", TechniqueName: "Remote Services", Tactic: TacticLateralMovement},
		{TechniqueID: "T1570", TechniqueName: "Lateral Tool Transfer", Tactic: TacticLateralMovement},
		{TechniqueID: "T1021.001", TechniqueName: "Remote Desktop Protocol", Tactic: TacticLateralMovement},
		{TechniqueID: "T1021.002", TechniqueName: "SMB/Windows Admin Shares", Tactic: TacticLateralMovement},
		{TechniqueID: "T1021.003", TechniqueName: "Distributed Component Object Model", Tactic: TacticLateralMovement},
		{TechniqueID: "T1021.006", TechniqueName: "Windows Remote Management", Tactic: TacticLateralMovement},
		{TechniqueID: "T1550.002", TechniqueName: "Pass the Hash", Tactic: TacticLateralMovement},
		{TechniqueID: "T1569.002", TechniqueName: "Service Execution", Tactic: TacticLateralMovement},

		// Collection
		{TechniqueID: "T1560", TechniqueName: "Archive Collected Data", Tactic: TacticCollection},
		{TechniqueID: "T1005", TechniqueName: "Data from Local System", Tactic: TacticCollection},

		// Command and Control
		{TechniqueID: "T1071", TechniqueName: "Application Layer Protocol", Tactic: TacticCommandAndControl},
		{TechniqueID: "T1105", TechniqueName: "Ingress Tool Transfer", Tactic: TacticCommandAndControl},
		{TechniqueID: "T1071.001", TechniqueName: "Web Protocols", Tactic: TacticCommandAndControl},
		{TechniqueID: "T1071.004", TechniqueName: "DNS", Tactic: TacticCommandAndControl},
		{TechniqueID: "T1572", TechniqueName: "Protocol Tunneling", Tactic: TacticCommandAndControl},
		{TechniqueID: "T1090", TechniqueName: "Proxy", Tactic: TacticCommandAndControl},

		// Exfiltration
		{TechniqueID: "T1048", TechniqueName: "Exfiltration Over Alternative Protocol", Tactic: TacticExfiltration},
		{TechniqueID: "T1041", TechniqueName: "Exfiltration Over C2 Channel", Tactic: TacticExfiltration},
		{TechniqueID: "T1048.003", TechniqueName: "Exfiltration Over Unencrypted Non-C2 Protocol", Tactic: TacticExfiltration},
		{TechniqueID: "T1567.002", TechniqueName: "Exfiltration to Cloud Storage", Tactic: TacticExfiltration},

		// Impact
		{TechniqueID: "T1486", TechniqueName: "Data Encrypted for Impact", Tactic: TacticImpact},
		{TechniqueID: "T1489", TechniqueName: "Service Stop", Tactic: TacticImpact},
		{TechniqueID: "T1490", TechniqueName: "Inhibit System Recovery", Tactic: TacticImpact},
		{TechniqueID: "T1529", TechniqueName: "System Shutdown/Reboot", Tactic: TacticImpact},
	}
}

// CoverageHeatMap groups attack coverages by tactic and calculates stats.
func CoverageHeatMap(coverages []AttackCoverage) map[string]TacticCoverage {
	result := make(map[string]TacticCoverage)
	for _, c := range coverages {
		tc := result[c.Tactic]
		tc.Tactic = c.Tactic
		tc.Total++
		if c.Tested {
			tc.Tested++
		}
		if c.Detected {
			tc.Detected++
		}
		if c.Blocked {
			tc.Blocked++
		}
		result[c.Tactic] = tc
	}
	for k, tc := range result {
		if tc.Total > 0 {
			tc.CoveragePercent = (float64(tc.Tested) / float64(tc.Total)) * 100
		}
		result[k] = tc
	}
	return result
}

// OverallCoverage returns the percentage of techniques tested, detected, and
// blocked across all provided coverages.
func OverallCoverage(coverages []AttackCoverage) (testedPct, detectedPct, blockedPct float64) {
	if len(coverages) == 0 {
		return 0, 0, 0
	}
	total := float64(len(coverages))
	var tested, detected, blocked float64
	for _, c := range coverages {
		if c.Tested {
			tested++
		}
		if c.Detected {
			detected++
		}
		if c.Blocked {
			blocked++
		}
	}
	return (tested / total) * 100, (detected / total) * 100, (blocked / total) * 100
}
