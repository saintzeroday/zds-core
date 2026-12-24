package diamond

// technique holds catalog info for a MITRE ATT&CK technique.
type technique struct {
	ID     string
	Name   string
	Tactic string
}

// techniqueCatalog contains the ~50 techniques ZDS can detect across all scanners.
var techniqueCatalog = map[string]technique{
	// AD Scanner — Account checks
	"T1558.003": {ID: "T1558.003", Name: "Kerberoasting", Tactic: "credential-access"},
	"T1558.004": {ID: "T1558.004", Name: "AS-REP Roasting", Tactic: "credential-access"},
	"T1558.001": {ID: "T1558.001", Name: "Golden Ticket", Tactic: "credential-access"},
	"T1558":     {ID: "T1558", Name: "Steal or Forge Kerberos Tickets", Tactic: "credential-access"},
	"T1078":     {ID: "T1078", Name: "Valid Accounts", Tactic: "defense-evasion"},
	"T1078.001": {ID: "T1078.001", Name: "Default Accounts", Tactic: "defense-evasion"},
	"T1078.002": {ID: "T1078.002", Name: "Domain Accounts", Tactic: "defense-evasion"},
	"T1078.003": {ID: "T1078.003", Name: "Local Accounts", Tactic: "defense-evasion"},
	"T1078.004": {ID: "T1078.004", Name: "Cloud Accounts", Tactic: "defense-evasion"},
	"T1003":     {ID: "T1003", Name: "OS Credential Dumping", Tactic: "credential-access"},
	"T1003.006": {ID: "T1003.006", Name: "DCSync", Tactic: "credential-access"},
	"T1110":     {ID: "T1110", Name: "Brute Force", Tactic: "credential-access"},
	"T1110.001": {ID: "T1110.001", Name: "Password Guessing", Tactic: "credential-access"},
	"T1110.003": {ID: "T1110.003", Name: "Password Spraying", Tactic: "credential-access"},
	"T1134":     {ID: "T1134", Name: "Access Token Manipulation", Tactic: "defense-evasion"},

	// AD Scanner — Delegation
	"T1550": {ID: "T1550", Name: "Use Alternate Authentication Material", Tactic: "lateral-movement"},
	"T1484": {ID: "T1484", Name: "Domain Policy Modification", Tactic: "defense-evasion"},

	// AD Scanner — Infrastructure
	"T1557": {ID: "T1557", Name: "Adversary-in-the-Middle", Tactic: "credential-access"},
	"T1210": {ID: "T1210", Name: "Exploitation of Remote Services", Tactic: "lateral-movement"},
	"T1547": {ID: "T1547", Name: "Boot or Logon Autostart Execution", Tactic: "persistence"},
	"T1087": {ID: "T1087", Name: "Account Discovery", Tactic: "discovery"},

	// AD Scanner — GPO
	"T1552.001": {ID: "T1552.001", Name: "Credentials in Files", Tactic: "credential-access"},
	"T1552.006": {ID: "T1552.006", Name: "Group Policy Preferences", Tactic: "credential-access"},
	"T1562.002": {ID: "T1562.002", Name: "Disable Windows Event Logging", Tactic: "defense-evasion"},

	// AD Scanner — ADCS
	"T1649": {ID: "T1649", Name: "Steal or Forge Authentication Certificates", Tactic: "credential-access"},
	"T1187": {ID: "T1187", Name: "Forced Authentication", Tactic: "credential-access"},

	// Attack Path
	"T1190": {ID: "T1190", Name: "Exploit Public-Facing Application", Tactic: "initial-access"},
	"T1021": {ID: "T1021", Name: "Remote Services", Tactic: "lateral-movement"},
	"T1199": {ID: "T1199", Name: "Trusted Relationship", Tactic: "initial-access"},

	// ITDR
	"T1548": {ID: "T1548", Name: "Abuse Elevation Control Mechanism", Tactic: "privilege-escalation"},
	"T1556": {ID: "T1556", Name: "Modify Authentication Process", Tactic: "credential-access"},
	"T1528": {ID: "T1528", Name: "Steal Application Access Token", Tactic: "credential-access"},

	// M365
	"T1567":     {ID: "T1567", Name: "Exfiltration Over Web Service", Tactic: "exfiltration"},
	"T1566":     {ID: "T1566", Name: "Phishing", Tactic: "initial-access"},
	"T1566.001": {ID: "T1566.001", Name: "Spearphishing Attachment", Tactic: "initial-access"},
	"T1566.002": {ID: "T1566.002", Name: "Spearphishing Link", Tactic: "initial-access"},
	"T1114.003": {ID: "T1114.003", Name: "Email Forwarding Rule", Tactic: "collection"},
	"T1562.008": {ID: "T1562.008", Name: "Disable Cloud Logs", Tactic: "defense-evasion"},
}

// LookupTechnique returns the name, tactic, and whether the technique exists
// in the ZDS detection catalog.
func LookupTechnique(id string) (name, tactic string, ok bool) {
	t, ok := techniqueCatalog[id]
	if !ok {
		return "", "", false
	}
	return t.Name, t.Tactic, true
}

// PhaseForTechnique returns the kill chain phase for a technique ID.
// Returns empty string if the technique is unknown.
func PhaseForTechnique(id string) string {
	t, ok := techniqueCatalog[id]
	if !ok {
		return ""
	}
	return PhaseForTactic(t.Tactic)
}

// AllDetectableTechniques returns every technique ZDS can detect as CoverageEntry values.
func AllDetectableTechniques() []CoverageEntry {
	var out []CoverageEntry
	for _, t := range techniqueCatalog {
		out = append(out, CoverageEntry{
			TechniqueID: t.ID,
			Name:        t.Name,
			Tactic:      t.Tactic,
			Phase:       PhaseForTactic(t.Tactic),
			Source:      sourceForTechnique(t.ID),
		})
	}
	return out
}

// sourceForTechnique returns which ZDS component detects a technique.
func sourceForTechnique(id string) string {
	switch id {
	case "T1190", "T1021", "T1199":
		return "attackpath"
	case "T1548", "T1556", "T1528", "T1110.001", "T1110.003":
		return "itdr"
	case "T1567", "T1566", "T1566.001", "T1566.002", "T1114.003", "T1562.008", "T1078.004":
		return "m365"
	default:
		return "ad_scanner"
	}
}
