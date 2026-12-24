package memscan

import "strings"

// Anti-EDR / injection heuristic library. Each Indicator is a set of case-folded
// substrings; a carved string (ASCII or UTF-16LE, both already decoded to text
// by carve.go) that contains any needle raises the finding. These are triage
// signals — they say "this image is worth a full Volatility pass," not "this is
// definitively malware." The authoritative EDR-hook determination is the
// kernel-structure analysis in the Volatility plugin, not byte carving.

// Indicator is one named heuristic over carved strings.
type Indicator struct {
	ID       string
	Title    string
	Severity string
	Category string   // grouping: "injection", "edr-tamper", "tooling", "recon"
	Attack   []string // MITRE ATT&CK technique IDs
	needles  []string // case-folded; match if any is a substring of the carved text
}

// match reports whether lower (an already-lowercased carved string) contains any
// needle.
func (in *Indicator) match(lower string) bool {
	for _, n := range in.needles {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

// folded lowercases needles once so matching is a plain substring test.
func folded(ss ...string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strings.ToLower(s)
	}
	return out
}

// DefaultIndicators is the built-in library, ordered roughly by how strongly a
// hit implicates EDR tampering.
var DefaultIndicators = []Indicator{
	// ---- EDR tamper / unhooking -------------------------------------------
	{
		ID: "amsi-bypass", Title: "AMSI bypass reference", Severity: SevHigh, Category: "edr-tamper",
		Attack:  []string{"T1562.001"},
		needles: folded("AmsiScanBuffer", "AmsiOpenSession", "AmsiInitialize"),
	},
	{
		ID: "etw-patch", Title: "ETW provider tamper reference", Severity: SevHigh, Category: "edr-tamper",
		Attack:  []string{"T1562.006"},
		needles: folded("EtwEventWrite", "EtwEventWriteFull", "NtTraceEvent"),
	},
	{
		// EDRSilencer and clones add persistent WFP BLOCK filters to silence EDR
		// egress. These hardcoded provider/filter strings are serialized into the
		// BFE registry policy blob and resident in BFE's svchost memory — a
		// near-zero-false-positive attribution hit. The authoritative determination
		// (which EDR path is silenced, filter structure) is the native registry
		// carve in memimage; this is the byte-level triage flag.
		ID: "edrsilencer", Title: "EDRSilencer WFP-silencing artifact", Severity: SevCritical, Category: "edr-tamper",
		Attack: []string{"T1562.006", "T1562.001"},
		needles: folded(
			"Microsoft Windows WFP Built-in custom provider.",
			"Custom Outbound Filter",
			"EDRSilencer",
		),
	},
	{
		// WFP filter-management API surface — corroborates a process that
		// programmatically added filtering-platform filters (the EDRSilencer
		// technique). Weaker on its own than the attribution strings above.
		ID: "wfp-filter-api", Title: "WFP filter-management API reference", Severity: SevMedium, Category: "edr-tamper",
		Attack:  []string{"T1562.006"},
		needles: folded("FwpmFilterAdd", "FwpmEngineOpen", "FwpmProviderAdd", "FWPM_LAYER_ALE_AUTH_CONNECT", "fwpuclnt.dll"),
	},
	{
		ID: "ntdll-unhook", Title: "ntdll unhooking / fresh-copy reference", Severity: SevHigh, Category: "edr-tamper",
		Attack:  []string{"T1562.001"},
		needles: folded("\\KnownDlls\\ntdll.dll", "PerformUnhook", "RefreshPE"),
	},
	// ---- Process injection primitives -------------------------------------
	{
		ID: "remote-alloc", Title: "Remote memory-allocation API", Severity: SevMedium, Category: "injection",
		Attack:  []string{"T1055.001", "T1055.002"},
		needles: folded("VirtualAllocEx", "NtAllocateVirtualMemory", "VirtualProtectEx", "NtProtectVirtualMemory"),
	},
	{
		ID: "remote-write", Title: "Remote process-write API", Severity: SevMedium, Category: "injection",
		Attack:  []string{"T1055"},
		needles: folded("WriteProcessMemory", "NtWriteVirtualMemory"),
	},
	{
		ID: "remote-thread", Title: "Remote-thread / APC injection API", Severity: SevHigh, Category: "injection",
		Attack:  []string{"T1055.002", "T1055.004"},
		needles: folded("CreateRemoteThread", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread"),
	},
	{
		ID: "section-map", Title: "Section-mapping injection API", Severity: SevMedium, Category: "injection",
		Attack:  []string{"T1055.005"},
		needles: folded("NtMapViewOfSection", "NtCreateSection", "MapViewOfFile2"),
	},
	{
		ID: "user-hook", Title: "User-mode hook installation API", Severity: SevMedium, Category: "injection",
		Attack:  []string{"T1056.004", "T1574"},
		needles: folded("SetWindowsHookEx", "SetWinEventHook"),
	},
	{
		ID: "reflective-load", Title: "Reflective / manual DLL loading", Severity: SevHigh, Category: "injection",
		Attack:  []string{"T1055.001", "T1620"},
		needles: folded("ReflectiveLoader", "LdrpLoadDll", "ManualMap"),
	},
	// ---- Known offensive tooling ------------------------------------------
	{
		ID: "cobaltstrike", Title: "Cobalt Strike beacon artifact", Severity: SevCritical, Category: "tooling",
		Attack:  []string{"T1071", "T1055"},
		needles: folded("beacon.dll", "beacon.x64.dll", "ReflectiveLoader@", "%s as %s\\%s: %d", "could not connect to pipe"),
	},
	{
		ID: "mimikatz", Title: "Mimikatz credential-theft artifact", Severity: SevCritical, Category: "tooling",
		Attack:  []string{"T1003.001"},
		needles: folded("sekurlsa", "mimikatz", "gentilkiwi", "logonpasswords", "kerberos::"),
	},
	{
		ID: "meterpreter", Title: "Meterpreter / Metasploit payload artifact", Severity: SevCritical, Category: "tooling",
		Attack:  []string{"T1059", "T1105"},
		needles: folded("metsrv", "meterpreter", "stdapi_", "priv_passwd_get_sam_hashes"),
	},
	{
		ID: "sliver-brute", Title: "Sliver / BruteRatel implant artifact", Severity: SevCritical, Category: "tooling",
		Attack:  []string{"T1071"},
		needles: folded("sliver", "bruteratel", "brute_ratel", "badger_"),
	},
	// ---- Recon / lateral movement -----------------------------------------
	{
		ID: "lsass-access", Title: "LSASS memory access reference", Severity: SevHigh, Category: "recon",
		Attack:  []string{"T1003.001"},
		needles: folded("lsass.exe", "MiniDumpWriteDump", "\\lsass"),
	},
}

// scanString runs every default indicator against one carved string and returns
// the findings it produces (usually zero or one). Callers dedupe by (rule,off).
func scanString(cs CarvedString) []Finding {
	lower := strings.ToLower(cs.Text)
	var out []Finding
	for i := range DefaultIndicators {
		in := &DefaultIndicators[i]
		if in.match(lower) {
			out = append(out, Finding{
				Category: "indicator",
				Rule:     in.ID,
				Title:    in.Title,
				Severity: in.Severity,
				Offset:   cs.Off,
				Evidence: redactEvidence(cs.Text),
				Detail:   in.Category,
				Attack:   in.Attack,
			})
		}
	}
	return out
}

// redactEvidence trims a carved string to a short, safe snippet for the report.
func redactEvidence(s string) string {
	s = strings.TrimSpace(s)
	const max = 80
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}
