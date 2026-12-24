package casemgmt

// DefaultPlaybooks returns five built-in response playbooks.
func DefaultPlaybooks() []Playbook {
	return []Playbook{
		{
			ID:          1,
			Name:        "Phishing Triage",
			Description: "Standard response procedure for reported phishing emails",
			Category:    "security_incident",
			Author:      "system",
			Version:     "1.0",
			Steps: []PlaybookStep{
				{Order: 1, Title: "Extract IOCs", Description: "Extract URLs, domains, IPs, and hashes from the reported email", Action: "manual", AssignTo: "analyst", SLAMinutes: 30},
				{Order: 2, Title: "Check reputation", Description: "Query threat intel feeds for extracted IOCs", Action: "automated", AssignTo: "analyst", SLAMinutes: 15},
				{Order: 3, Title: "Block sender", Description: "Add sender address and domain to email block list", Action: "manual", AssignTo: "analyst", SLAMinutes: 15},
				{Order: 4, Title: "Notify user", Description: "Inform the reporting user of findings and next steps", Action: "manual", AssignTo: "analyst", SLAMinutes: 30},
				{Order: 5, Title: "Check for clicks", Description: "Search proxy and DNS logs for any users who clicked the link", Action: "automated", AssignTo: "analyst", SLAMinutes: 30},
				{Order: 6, Title: "Remediate", Description: "Remove phishing email from all inboxes and reset credentials if needed", Action: "manual", AssignTo: "analyst", SLAMinutes: 60},
				{Order: 7, Title: "Report", Description: "Document findings and update case with final status", Action: "manual", AssignTo: "analyst", SLAMinutes: 30},
			},
		},
		{
			ID:          2,
			Name:        "Malware Containment",
			Description: "Containment and remediation procedure for malware infections",
			Category:    "security_incident",
			Author:      "system",
			Version:     "1.0",
			Steps: []PlaybookStep{
				{Order: 1, Title: "Isolate host", Description: "Network-isolate the infected host to prevent lateral movement", Action: "manual", AssignTo: "analyst", SLAMinutes: 15},
				{Order: 2, Title: "Collect artifacts", Description: "Capture memory dump, disk image, and relevant logs", Action: "manual", AssignTo: "analyst", SLAMinutes: 60},
				{Order: 3, Title: "Analyze malware", Description: "Perform static and dynamic analysis of the malware sample", Action: "manual", AssignTo: "analyst", SLAMinutes: 120},
				{Order: 4, Title: "Remove malware", Description: "Clean the infected system or reimage if necessary", Action: "manual", AssignTo: "analyst", SLAMinutes: 60},
				{Order: 5, Title: "Restore", Description: "Restore the host to production and verify functionality", Action: "manual", AssignTo: "analyst", SLAMinutes: 60},
				{Order: 6, Title: "Monitor", Description: "Enable enhanced monitoring on the restored host for 72 hours", Action: "automated", AssignTo: "analyst", SLAMinutes: 30},
			},
		},
		{
			ID:          3,
			Name:        "Data Breach Response",
			Description: "Full response procedure for confirmed or suspected data breaches",
			Category:    "security_incident",
			Author:      "system",
			Version:     "1.0",
			Steps: []PlaybookStep{
				{Order: 1, Title: "Scope the breach", Description: "Determine what data was accessed, by whom, and the time window", Action: "manual", AssignTo: "lead_analyst", SLAMinutes: 120},
				{Order: 2, Title: "Preserve evidence", Description: "Ensure all logs, access records, and artifacts are preserved", Action: "manual", AssignTo: "analyst", SLAMinutes: 60},
				{Order: 3, Title: "Assess impact", Description: "Classify the data involved and determine regulatory obligations", Action: "manual", AssignTo: "lead_analyst", SLAMinutes: 120},
				{Order: 4, Title: "Notify legal", Description: "Brief legal counsel on breach scope and regulatory requirements", Action: "approval_required", AssignTo: "lead_analyst", SLAMinutes: 60},
				{Order: 5, Title: "Contain", Description: "Revoke compromised credentials, close attack vectors", Action: "manual", AssignTo: "analyst", SLAMinutes: 60},
				{Order: 6, Title: "Remediate", Description: "Patch vulnerabilities and harden affected systems", Action: "manual", AssignTo: "analyst", SLAMinutes: 240},
				{Order: 7, Title: "Notify affected parties", Description: "Send breach notifications per regulatory requirements", Action: "approval_required", AssignTo: "lead_analyst", SLAMinutes: 1440},
				{Order: 8, Title: "Post-mortem", Description: "Conduct root cause analysis and document lessons learned", Action: "manual", AssignTo: "lead_analyst", SLAMinutes: 480},
			},
		},
		{
			ID:          4,
			Name:        "Vulnerability Remediation",
			Description: "Standard procedure for triaging and remediating vulnerabilities",
			Category:    "vulnerability",
			Author:      "system",
			Version:     "1.0",
			Steps: []PlaybookStep{
				{Order: 1, Title: "Validate finding", Description: "Confirm the vulnerability is real and not a false positive", Action: "manual", AssignTo: "analyst", SLAMinutes: 60},
				{Order: 2, Title: "Assess risk", Description: "Determine exploitability, impact, and affected asset criticality", Action: "manual", AssignTo: "analyst", SLAMinutes: 60},
				{Order: 3, Title: "Plan remediation", Description: "Identify the fix, test in staging, and schedule deployment", Action: "manual", AssignTo: "analyst", SLAMinutes: 120},
				{Order: 4, Title: "Deploy fix", Description: "Apply the patch or configuration change to production", Action: "approval_required", AssignTo: "analyst", SLAMinutes: 240},
				{Order: 5, Title: "Verify fix", Description: "Re-scan the asset to confirm the vulnerability is resolved", Action: "automated", AssignTo: "analyst", SLAMinutes: 60},
			},
		},
		{
			ID:          5,
			Name:        "Insider Threat Investigation",
			Description: "Investigation procedure for suspected insider threat activity",
			Category:    "investigation",
			Author:      "system",
			Version:     "1.0",
			Steps: []PlaybookStep{
				{Order: 1, Title: "Preserve logs", Description: "Ensure all access logs, email logs, and DLP alerts are preserved", Action: "manual", AssignTo: "lead_analyst", SLAMinutes: 60},
				{Order: 2, Title: "Review access", Description: "Analyze the subject's access patterns and data transfers", Action: "manual", AssignTo: "analyst", SLAMinutes: 240},
				{Order: 3, Title: "Interview", Description: "Coordinate with HR and legal to interview the subject if appropriate", Action: "approval_required", AssignTo: "lead_analyst", SLAMinutes: 480},
				{Order: 4, Title: "Assess damage", Description: "Determine what data or systems were compromised", Action: "manual", AssignTo: "analyst", SLAMinutes: 240},
				{Order: 5, Title: "Remediate access", Description: "Revoke or modify the subject's access as directed", Action: "approval_required", AssignTo: "lead_analyst", SLAMinutes: 60},
				{Order: 6, Title: "Document", Description: "Complete investigation report with findings and recommendations", Action: "manual", AssignTo: "lead_analyst", SLAMinutes: 240},
			},
		},
	}
}
