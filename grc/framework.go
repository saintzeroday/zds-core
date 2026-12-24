package grc

import "sort"

// DefaultFrameworkMappings returns built-in control-to-framework mappings.
func DefaultFrameworkMappings() []FrameworkMapping {
	return []FrameworkMapping{
		// NIST 800-171 Rev 2
		{ControlID: "AC-1", Framework: "nist-800-171", RequirementID: "3.1.1", Description: "limit system access to authorized users"},
		{ControlID: "AC-2", Framework: "nist-800-171", RequirementID: "3.1.2", Description: "limit system access to the types of transactions and functions that authorized users are permitted to execute"},
		{ControlID: "AC-3", Framework: "nist-800-171", RequirementID: "3.1.3", Description: "control the flow of CUI in accordance with approved authorizations"},
		{ControlID: "AC-4", Framework: "nist-800-171", RequirementID: "3.1.5", Description: "employ the principle of least privilege"},
		{ControlID: "AU-1", Framework: "nist-800-171", RequirementID: "3.3.1", Description: "create and retain system audit logs and records"},
		{ControlID: "AU-2", Framework: "nist-800-171", RequirementID: "3.3.2", Description: "ensure actions of individual system users can be uniquely traced"},
		{ControlID: "AT-1", Framework: "nist-800-171", RequirementID: "3.2.1", Description: "ensure personnel are aware of security risks"},
		{ControlID: "AT-2", Framework: "nist-800-171", RequirementID: "3.2.2", Description: "ensure personnel are trained to carry out security responsibilities"},
		{ControlID: "CM-1", Framework: "nist-800-171", RequirementID: "3.4.1", Description: "establish and maintain baseline configurations"},
		{ControlID: "CM-2", Framework: "nist-800-171", RequirementID: "3.4.2", Description: "establish and enforce security configuration settings"},
		{ControlID: "IA-1", Framework: "nist-800-171", RequirementID: "3.5.1", Description: "identify system users and processes acting on behalf of users"},
		{ControlID: "IA-2", Framework: "nist-800-171", RequirementID: "3.5.2", Description: "authenticate identities of users, processes, or devices"},
		{ControlID: "IR-1", Framework: "nist-800-171", RequirementID: "3.6.1", Description: "establish an operational incident-handling capability"},
		{ControlID: "IR-2", Framework: "nist-800-171", RequirementID: "3.6.2", Description: "track, document, and report incidents"},
		{ControlID: "MA-1", Framework: "nist-800-171", RequirementID: "3.7.1", Description: "perform maintenance on organizational systems"},
		{ControlID: "MP-1", Framework: "nist-800-171", RequirementID: "3.8.1", Description: "protect system media containing CUI"},
		{ControlID: "PE-1", Framework: "nist-800-171", RequirementID: "3.10.1", Description: "limit physical access to organizational systems"},
		{ControlID: "RA-1", Framework: "nist-800-171", RequirementID: "3.11.1", Description: "periodically assess risk to organizational operations"},
		{ControlID: "SC-1", Framework: "nist-800-171", RequirementID: "3.13.1", Description: "monitor, control, and protect communications at external boundaries"},
		{ControlID: "SI-1", Framework: "nist-800-171", RequirementID: "3.14.1", Description: "identify, report, and correct system flaws in a timely manner"},

		// CMMC L2 (maps 1:1 to NIST 800-171)
		{ControlID: "AC-1", Framework: "cmmc-l2", RequirementID: "AC.L2-3.1.1", Description: "limit system access to authorized users"},
		{ControlID: "AC-2", Framework: "cmmc-l2", RequirementID: "AC.L2-3.1.2", Description: "limit system access to authorized transaction types"},
		{ControlID: "AU-1", Framework: "cmmc-l2", RequirementID: "AU.L2-3.3.1", Description: "create and retain audit logs"},
		{ControlID: "AU-2", Framework: "cmmc-l2", RequirementID: "AU.L2-3.3.2", Description: "ensure individual accountability via audit"},
		{ControlID: "AT-1", Framework: "cmmc-l2", RequirementID: "AT.L2-3.2.1", Description: "security awareness"},
		{ControlID: "CM-1", Framework: "cmmc-l2", RequirementID: "CM.L2-3.4.1", Description: "baseline configurations"},
		{ControlID: "IA-1", Framework: "cmmc-l2", RequirementID: "IA.L2-3.5.1", Description: "identify system users"},
		{ControlID: "IA-2", Framework: "cmmc-l2", RequirementID: "IA.L2-3.5.2", Description: "authenticate identities"},
		{ControlID: "IR-1", Framework: "cmmc-l2", RequirementID: "IR.L2-3.6.1", Description: "incident handling"},
		{ControlID: "IR-2", Framework: "cmmc-l2", RequirementID: "IR.L2-3.6.2", Description: "incident tracking and reporting"},
		{ControlID: "SC-1", Framework: "cmmc-l2", RequirementID: "SC.L2-3.13.1", Description: "boundary protection"},
		{ControlID: "SI-1", Framework: "cmmc-l2", RequirementID: "SI.L2-3.14.1", Description: "flaw remediation"},

		// SOC 2 Trust Service Criteria
		{ControlID: "AC-1", Framework: "soc2-cc", RequirementID: "CC6.1", Description: "logical and physical access controls"},
		{ControlID: "AC-2", Framework: "soc2-cc", RequirementID: "CC6.2", Description: "prior to issuing system credentials and granting system access"},
		{ControlID: "AC-3", Framework: "soc2-cc", RequirementID: "CC6.3", Description: "role-based access and least privilege"},
		{ControlID: "AU-1", Framework: "soc2-cc", RequirementID: "CC7.1", Description: "detect and monitor anomalies"},
		{ControlID: "AU-2", Framework: "soc2-cc", RequirementID: "CC7.2", Description: "monitor system components for anomalies"},
		{ControlID: "CM-1", Framework: "soc2-cc", RequirementID: "CC8.1", Description: "authorize, design, develop, configure, document, test, approve, and implement changes"},
		{ControlID: "IR-1", Framework: "soc2-cc", RequirementID: "CC7.3", Description: "evaluate and respond to security events"},
		{ControlID: "IR-2", Framework: "soc2-cc", RequirementID: "CC7.4", Description: "respond to identified security incidents"},
		{ControlID: "RA-1", Framework: "soc2-cc", RequirementID: "CC3.2", Description: "risk assessment considering fraud"},
		{ControlID: "SC-1", Framework: "soc2-cc", RequirementID: "CC6.6", Description: "restrict system access through network segmentation"},
		{ControlID: "SI-1", Framework: "soc2-cc", RequirementID: "CC7.1", Description: "vulnerability management"},
		{ControlID: "IA-1", Framework: "soc2-cc", RequirementID: "CC6.1", Description: "identity verification"},
		{ControlID: "AT-1", Framework: "soc2-cc", RequirementID: "CC1.4", Description: "security awareness training"},
		{ControlID: "PE-1", Framework: "soc2-cc", RequirementID: "CC6.4", Description: "physical access restrictions"},
		{ControlID: "MA-1", Framework: "soc2-cc", RequirementID: "CC8.1", Description: "change management for maintenance"},

		// ISO 27001 Annex A
		{ControlID: "AC-1", Framework: "iso27001", RequirementID: "A.9.1.1", Description: "access control policy"},
		{ControlID: "AC-2", Framework: "iso27001", RequirementID: "A.9.2.1", Description: "user registration and de-registration"},
		{ControlID: "AU-1", Framework: "iso27001", RequirementID: "A.12.4.1", Description: "event logging"},
		{ControlID: "AU-2", Framework: "iso27001", RequirementID: "A.12.4.3", Description: "administrator and operator logs"},
		{ControlID: "AT-1", Framework: "iso27001", RequirementID: "A.7.2.2", Description: "information security awareness, education, and training"},
		{ControlID: "CM-1", Framework: "iso27001", RequirementID: "A.12.1.2", Description: "change management"},
		{ControlID: "IA-1", Framework: "iso27001", RequirementID: "A.9.2.4", Description: "management of secret authentication information"},
		{ControlID: "IA-2", Framework: "iso27001", RequirementID: "A.9.4.2", Description: "secure log-on procedures"},
		{ControlID: "IR-1", Framework: "iso27001", RequirementID: "A.16.1.1", Description: "responsibilities and procedures for incident management"},
		{ControlID: "IR-2", Framework: "iso27001", RequirementID: "A.16.1.2", Description: "reporting information security events"},
		{ControlID: "SC-1", Framework: "iso27001", RequirementID: "A.13.1.1", Description: "network controls"},
		{ControlID: "PE-1", Framework: "iso27001", RequirementID: "A.11.1.1", Description: "physical security perimeter"},
		{ControlID: "MP-1", Framework: "iso27001", RequirementID: "A.8.3.1", Description: "management of removable media"},
		{ControlID: "RA-1", Framework: "iso27001", RequirementID: "A.12.6.1", Description: "management of technical vulnerabilities"},
		{ControlID: "SI-1", Framework: "iso27001", RequirementID: "A.12.2.1", Description: "controls against malware"},

		// CIS Controls v8
		{ControlID: "AC-1", Framework: "cis-v8", RequirementID: "CIS-6", Description: "access control management"},
		{ControlID: "AC-2", Framework: "cis-v8", RequirementID: "CIS-5", Description: "account management"},
		{ControlID: "AU-1", Framework: "cis-v8", RequirementID: "CIS-8", Description: "audit log management"},
		{ControlID: "AT-1", Framework: "cis-v8", RequirementID: "CIS-14", Description: "security awareness and skills training"},
		{ControlID: "CM-1", Framework: "cis-v8", RequirementID: "CIS-4", Description: "secure configuration of enterprise assets and software"},
		{ControlID: "CM-2", Framework: "cis-v8", RequirementID: "CIS-2", Description: "inventory and control of software assets"},
		{ControlID: "IA-1", Framework: "cis-v8", RequirementID: "CIS-6", Description: "access control management — authentication"},
		{ControlID: "IR-1", Framework: "cis-v8", RequirementID: "CIS-17", Description: "incident response management"},
		{ControlID: "MA-1", Framework: "cis-v8", RequirementID: "CIS-1", Description: "inventory and control of enterprise assets"},
		{ControlID: "RA-1", Framework: "cis-v8", RequirementID: "CIS-7", Description: "continuous vulnerability management"},
		{ControlID: "SC-1", Framework: "cis-v8", RequirementID: "CIS-12", Description: "network infrastructure management"},
		{ControlID: "SC-2", Framework: "cis-v8", RequirementID: "CIS-13", Description: "network monitoring and defense"},
		{ControlID: "SI-1", Framework: "cis-v8", RequirementID: "CIS-10", Description: "malware defenses"},
		{ControlID: "MP-1", Framework: "cis-v8", RequirementID: "CIS-3", Description: "data protection"},
		{ControlID: "PE-1", Framework: "cis-v8", RequirementID: "CIS-1", Description: "enterprise asset inventory — physical"},

		// HIPAA Security Rule
		{ControlID: "AC-1", Framework: "hipaa", RequirementID: "§164.312(a)(1)", Description: "access control — unique user identification"},
		{ControlID: "AC-2", Framework: "hipaa", RequirementID: "§164.312(a)(2)", Description: "access control — automatic logoff and encryption"},
		{ControlID: "AU-1", Framework: "hipaa", RequirementID: "§164.312(b)", Description: "audit controls"},
		{ControlID: "IA-1", Framework: "hipaa", RequirementID: "§164.312(d)", Description: "person or entity authentication"},
		{ControlID: "SC-1", Framework: "hipaa", RequirementID: "§164.312(e)(1)", Description: "transmission security"},
		{ControlID: "IR-1", Framework: "hipaa", RequirementID: "§164.308(a)(6)", Description: "security incident procedures"},
		{ControlID: "RA-1", Framework: "hipaa", RequirementID: "§164.308(a)(1)", Description: "risk analysis and risk management"},
		{ControlID: "AT-1", Framework: "hipaa", RequirementID: "§164.308(a)(5)", Description: "security awareness and training"},
		{ControlID: "PE-1", Framework: "hipaa", RequirementID: "§164.310(a)(1)", Description: "facility access controls"},
		{ControlID: "MP-1", Framework: "hipaa", RequirementID: "§164.310(d)(1)", Description: "device and media controls"},
	}
}

// SummarizeCompliance aggregates control statuses for a given framework.
func SummarizeCompliance(controls []Control, framework string) ComplianceSummary {
	summary := ComplianceSummary{Framework: framework}
	for _, c := range controls {
		if !hasFramework(c.Frameworks, framework) {
			continue
		}
		summary.TotalControls++
		switch c.Status {
		case "implemented":
			summary.Implemented++
		case "partially_implemented":
			summary.PartiallyImplemented++
		case "planned":
			summary.Planned++
		case "not_applicable":
			summary.NotApplicable++
		}
	}
	applicable := summary.TotalControls - summary.NotApplicable
	if applicable > 0 {
		summary.CompliancePercent = float64(summary.Implemented) / float64(applicable) * 100
	}
	return summary
}

// ListFrameworks returns a sorted list of framework names from the control-to-
// framework reference mappings (NIST 800-171/CMMC/etc. crosswalk reference data).
func ListFrameworks() []string {
	seen := map[string]bool{}
	for _, m := range DefaultFrameworkMappings() {
		seen[m.Framework] = true
	}
	frameworks := make([]string, 0, len(seen))
	for f := range seen {
		frameworks = append(frameworks, f)
	}
	sort.Strings(frameworks)
	return frameworks
}

// AIControlFrameworks returns the sorted, unique frameworks that the built-in AI
// controls are actually tagged with — i.e. the frameworks SummarizeCompliance can
// score. The `grc frameworks`/`grc compliance` commands use this so the two agree
// (ListFrameworks' reference crosswalk uses a different control-ID namespace and
// would always score 0%).
func AIControlFrameworks() []string {
	seen := map[string]bool{}
	for _, c := range AIControls() {
		for _, f := range c.Frameworks {
			seen[f] = true
		}
	}
	frameworks := make([]string, 0, len(seen))
	for f := range seen {
		frameworks = append(frameworks, f)
	}
	sort.Strings(frameworks)
	return frameworks
}

// ControlsByFramework returns controls that are relevant to the given framework.
func ControlsByFramework(controls []Control, mappings []FrameworkMapping, framework string) []Control {
	controlIDs := map[string]bool{}
	for _, m := range mappings {
		if m.Framework == framework {
			controlIDs[m.ControlID] = true
		}
	}
	var result []Control
	for _, c := range controls {
		if controlIDs[c.ControlID] {
			result = append(result, c)
		}
	}
	return result
}

func hasFramework(frameworks []string, target string) bool {
	for _, f := range frameworks {
		if f == target {
			return true
		}
	}
	return false
}
