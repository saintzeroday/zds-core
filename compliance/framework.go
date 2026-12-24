// Package compliance turns ZDS's native security checks into framework-mapped
// compliance results. The core idea: a check is one technical evaluation; a
// framework is a view over checks via a control-mapping table. One check
// satisfies many controls across many frameworks, so a check is authored once
// and scored against every framework it maps to.
//
// NIST 800-53/171, HIPAA, and CIS mappings are authored natively. DISA STIG and
// Microsoft Security Baseline rule IDs are populated when the authoritative
// content is imported (roadmap Phase 3); until then those frameworks are
// "aligned" by topic, never claimed as certified. See COMPLIANCE-FRAMEWORKS-PLAN.md.
package compliance

// ControlRef is a single control a check satisfies within a framework.
type ControlRef struct {
	Framework string `json:"framework"` // framework ID, e.g. "nist-800-53"
	Control   string `json:"control"`   // control ID, e.g. "SC-8"
}

// Framework is a selectable compliance methodology.
type Framework struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// Authority is "native-aligned" (mappings authored by ZDS) or
	// "import-pending" (awaiting authoritative content before it can be scored).
	Authority string `json:"authority"`
}

// Frameworks is the registry of selectable methodologies.
var Frameworks = []Framework{
	{"nist-800-53", "NIST SP 800-53 Rev 5", "Security and Privacy Controls for Information Systems", "native-aligned"},
	{"nist-800-171", "NIST SP 800-171 Rev 2", "Protecting Controlled Unclassified Information (CMMC basis)", "native-aligned"},
	{"hipaa", "HIPAA Security Rule", "45 CFR Part 164 Subpart C — administrative, physical, technical safeguards", "native-aligned"},
	{"cis-v8", "CIS Controls v8", "Center for Internet Security critical security controls", "native-aligned"},
	{"disa-stig", "DISA STIG", "DoD Security Technical Implementation Guides (import authoritative content from cyber.mil)", "import-pending"},
	{"ms-sec-baseline", "Microsoft Security Baseline", "Microsoft Security Compliance Toolkit baselines", "import-pending"},
}

// FrameworkByID returns the framework with the given ID.
func FrameworkByID(id string) (Framework, bool) {
	for _, f := range Frameworks {
		if f.ID == id {
			return f, true
		}
	}
	return Framework{}, false
}
