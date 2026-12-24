package compliance

// ControlMap maps a native check ID to the controls it satisfies across
// frameworks. One check satisfies many controls — author once, score everywhere.
//
// NIST 800-53 Rev 5, HIPAA Security Rule, and CIS Controls v8 mappings are
// authored here. NIST 800-171 is included where the derived requirement is
// unambiguous. DISA STIG and Microsoft Security Baseline are intentionally
// absent until their authoritative rule IDs are imported (Phase 3) — the native
// checks are STIG/baseline-aligned by topic, but we do not invent rule numbers.
var ControlMap = map[string][]ControlRef{
	// --- Account hygiene (ACCT) ---
	"ACCT-001": {{"nist-800-53", "IA-5(1)"}, {"nist-800-53", "AC-6"}, {"hipaa", "164.312(d)"}, {"cis-v8", "CIS 5"}},
	"ACCT-002": {{"nist-800-53", "IA-2"}, {"nist-800-53", "IA-5"}, {"hipaa", "164.312(d)"}, {"cis-v8", "CIS 6"}},
	"ACCT-003": {{"nist-800-53", "IA-5(1)"}, {"nist-800-171", "3.5.7"}, {"hipaa", "164.308(a)(5)(ii)(D)"}, {"cis-v8", "CIS 5"}},
	"ACCT-004": {{"nist-800-53", "AC-6(5)"}, {"nist-800-53", "AC-2"}, {"nist-800-171", "3.1.5"}, {"hipaa", "164.308(a)(4)"}, {"cis-v8", "CIS 5"}, {"cis-v8", "CIS 6"}},
	"ACCT-005": {{"nist-800-53", "AC-2(3)"}, {"nist-800-171", "3.1.1"}, {"hipaa", "164.308(a)(3)(ii)(C)"}, {"cis-v8", "CIS 5"}},
	"ACCT-006": {{"nist-800-53", "IA-5(1)"}, {"nist-800-53", "SC-28"}, {"hipaa", "164.312(a)(2)(iv)"}, {"cis-v8", "CIS 3"}},
	"ACCT-007": {{"nist-800-53", "IA-5(1)"}, {"nist-800-171", "3.5.7"}, {"hipaa", "164.308(a)(5)(ii)(D)"}, {"cis-v8", "CIS 5"}},
	"ACCT-008": {{"nist-800-53", "AC-2"}, {"nist-800-53", "IA-4"}, {"hipaa", "164.308(a)(4)"}, {"cis-v8", "CIS 5"}},

	// --- AD Certificate Services (ADCS / ESC*) ---
	"ADCS-001": {{"nist-800-53", "SC-17"}, {"nist-800-53", "SC-12"}, {"nist-800-53", "AC-6"}, {"cis-v8", "CIS 4"}},
	"ADCS-002": {{"nist-800-53", "AC-3"}, {"nist-800-53", "SC-17"}, {"cis-v8", "CIS 3"}, {"cis-v8", "CIS 4"}},
	"ADCS-003": {{"nist-800-53", "SC-17"}, {"nist-800-53", "SC-12"}, {"cis-v8", "CIS 4"}},
	"ADCS-004": {{"nist-800-53", "SC-8"}, {"nist-800-53", "SC-17"}, {"hipaa", "164.312(e)(1)"}, {"cis-v8", "CIS 4"}},

	// --- Delegation / privilege (DELEG) ---
	"DELEG-001": {{"nist-800-53", "AC-6"}, {"nist-800-53", "AC-3"}, {"nist-800-171", "3.1.5"}, {"cis-v8", "CIS 6"}},
	"DELEG-002": {{"nist-800-53", "AC-6"}, {"nist-800-53", "AC-3"}, {"cis-v8", "CIS 6"}},
	"DELEG-003": {{"nist-800-53", "AC-3"}, {"nist-800-53", "AC-6"}, {"nist-800-53", "CM-5"}, {"cis-v8", "CIS 5"}},
	"DELEG-004": {{"nist-800-53", "AC-6"}, {"nist-800-53", "AC-5"}, {"hipaa", "164.308(a)(4)"}, {"cis-v8", "CIS 5"}, {"cis-v8", "CIS 6"}},

	// --- Group Policy (GPO) ---
	"GPO-001": {{"nist-800-53", "IA-5(7)"}, {"nist-800-53", "AC-6"}, {"hipaa", "164.312(a)(2)(i)"}, {"cis-v8", "CIS 5"}},
	"GPO-002": {{"nist-800-53", "IA-5(7)"}, {"hipaa", "164.312(a)(2)(i)"}, {"cis-v8", "CIS 5"}},
	"GPO-003": {{"nist-800-53", "AU-2"}, {"nist-800-53", "AU-12"}, {"nist-800-171", "3.3.1"}, {"hipaa", "164.312(b)"}, {"cis-v8", "CIS 8"}},
	"GPO-004": {{"nist-800-53", "IA-5(1)"}, {"nist-800-53", "AC-6"}, {"hipaa", "164.312(a)(2)(i)"}, {"cis-v8", "CIS 4"}, {"cis-v8", "CIS 5"}},

	// --- Infrastructure / protocol hardening (INFRA) ---
	"INFRA-001": {{"nist-800-53", "CP-9"}, {"nist-800-53", "AU-11"}, {"cis-v8", "CIS 11"}},
	"INFRA-002": {{"nist-800-53", "SC-8"}, {"nist-800-53", "AC-17"}, {"nist-800-53", "SC-23"}, {"nist-800-171", "3.13.8"}, {"hipaa", "164.312(e)(1)"}, {"cis-v8", "CIS 3"}},
	"INFRA-003": {{"nist-800-53", "SC-8"}, {"nist-800-53", "SC-23"}, {"nist-800-171", "3.13.8"}, {"hipaa", "164.312(e)(2)(i)"}, {"cis-v8", "CIS 3"}},
	"INFRA-004": {{"nist-800-53", "SC-8"}, {"nist-800-53", "CM-7"}, {"hipaa", "164.312(e)(1)"}, {"cis-v8", "CIS 4"}},
	"INFRA-005": {{"nist-800-53", "CM-7"}, {"nist-800-171", "3.4.6"}, {"cis-v8", "CIS 4"}},
	"INFRA-006": {{"nist-800-53", "AC-3"}, {"nist-800-53", "AC-14"}, {"cis-v8", "CIS 3"}, {"cis-v8", "CIS 4"}},

	// --- Kerberos / crypto (KERB) ---
	"KERB-002": {{"nist-800-53", "SC-13"}, {"nist-800-53", "SC-8"}, {"hipaa", "164.312(a)(2)(iv)"}, {"cis-v8", "CIS 3"}},
	"KERB-003": {{"nist-800-53", "IA-2"}, {"nist-800-53", "IA-5"}, {"cis-v8", "CIS 6"}},
	"KERB-004": {{"nist-800-53", "IA-5(1)"}, {"nist-800-53", "SC-12"}, {"cis-v8", "CIS 5"}},
	"KERB-005": {{"nist-800-53", "AC-6"}, {"nist-800-53", "IA-5(1)"}, {"cis-v8", "CIS 5"}},
	"KERB-006": {{"nist-800-53", "SC-13"}, {"nist-800-171", "3.13.11"}, {"hipaa", "164.312(a)(2)(iv)"}, {"cis-v8", "CIS 3"}},
}

// ControlsFor returns the controls a check maps to within a single framework.
func ControlsFor(checkID, framework string) []string {
	var out []string
	for _, c := range ControlMap[checkID] {
		if c.Framework == framework {
			out = append(out, c.Control)
		}
	}
	return out
}
