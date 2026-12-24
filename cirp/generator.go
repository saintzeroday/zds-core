package cirp

import "encoding/json"

// GenerateDefaultPlan creates a CIRP template pre-populated with
// NIST 800-61 aligned sections for a given organization.
func GenerateDefaultPlan(orgName, industry string) *Plan {
	return &Plan{
		Status:   StatusDraft,
		Version:  1,
		OrgName:  orgName,
		Industry: industry,

		Scope:              mustJSON(defaultScope(orgName)),
		Objectives:         mustJSON(defaultObjectives()),
		ClassificationJSON: mustJSON(defaultClassification()),
		EscalationJSON:     mustJSON(defaultEscalation()),
		CommunicationJSON:  mustJSON(defaultCommTemplates()),
		DetectionJSON:      mustJSON(defaultDetection()),
		ContainmentJSON:    mustJSON(defaultContainment()),
		ToolsJSON:          mustJSON(defaultTools()),
		TrainingJSON:       mustJSON(defaultTraining()),
		RegulatoryJSON:     mustJSON(defaultRegulatory(industry)),
	}
}

func mustJSON(v interface{}) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "[]"
	}
	return string(b)
}

type scopeSection struct {
	Description string   `json:"description"`
	Systems     []string `json:"systems"`
	DataTypes   []string `json:"data_types"`
	Networks    []string `json:"networks"`
	Exclusions  []string `json:"exclusions"`
}

func defaultScope(orgName string) scopeSection {
	return scopeSection{
		Description: "This Cyber Incident Response Plan covers all information systems, networks, and data owned or operated by " + orgName + ".",
		Systems:     []string{"Servers (physical and virtual)", "Workstations and laptops", "Network infrastructure (firewalls, switches, routers)", "Cloud services and SaaS applications", "Mobile devices", "IoT and OT systems"},
		DataTypes:   []string{"Customer PII", "Employee PII", "Financial records", "Intellectual property", "Controlled Unclassified Information (CUI)", "Authentication credentials"},
		Networks:    []string{"Corporate LAN/WAN", "DMZ", "Guest networks", "VPN connections", "Cloud VPCs"},
		Exclusions:  []string{"Personal devices not enrolled in MDM", "Third-party systems not under organizational control"},
	}
}

func defaultObjectives() []string {
	return []string{
		"Detect and identify security incidents in a timely manner",
		"Minimize impact and damage from security incidents",
		"Contain threats and prevent further compromise",
		"Preserve evidence for forensic analysis and legal proceedings",
		"Restore affected systems and services to normal operation",
		"Comply with regulatory notification requirements",
		"Document lessons learned and improve security posture",
		"Maintain stakeholder confidence through transparent communication",
	}
}

func defaultClassification() []SeverityDefinition {
	return []SeverityDefinition{
		{
			Level:           "critical",
			Description:     "Active compromise of critical systems, data exfiltration confirmed, ransomware deployed, or imminent threat to business operations",
			ResponseTime:    "15 minutes",
			EscalationTime:  "30 minutes",
			NotifyExecutive: true,
			Examples:        "Ransomware encryption in progress, confirmed data breach with PII, domain controller compromise, active attacker with admin access",
		},
		{
			Level:           "high",
			Description:     "Confirmed security incident with potential for significant impact, unauthorized access to sensitive systems, or malware with lateral movement capability",
			ResponseTime:    "1 hour",
			EscalationTime:  "2 hours",
			NotifyExecutive: true,
			Examples:        "Compromised privileged account, malware on multiple systems, successful phishing with credential theft, unauthorized access to sensitive data",
		},
		{
			Level:           "medium",
			Description:     "Security event requiring investigation, potential policy violation, or isolated malware infection without lateral movement",
			ResponseTime:    "4 hours",
			EscalationTime:  "8 hours",
			NotifyExecutive: false,
			Examples:        "Single workstation malware infection, suspicious login from unusual location, DLP policy violation, vulnerability exploitation attempt",
		},
		{
			Level:           "low",
			Description:     "Minor security event, policy violation without confirmed compromise, or informational alert requiring review",
			ResponseTime:    "24 hours",
			EscalationTime:  "48 hours",
			NotifyExecutive: false,
			Examples:        "Failed brute force attempt, minor policy violation, phishing email reported but not clicked, informational vulnerability scan findings",
		},
	}
}

func defaultEscalation() []EscalationRule {
	return []EscalationRule{
		{
			Condition:   "severity = critical",
			NotifyRoles: `["incident_commander","executive","legal"]`,
			TimeLimit:   "30 minutes",
			Action:      "Page incident commander, notify CEO and legal counsel, activate war room",
		},
		{
			Condition:   "severity = high",
			NotifyRoles: `["incident_commander","lead_analyst"]`,
			TimeLimit:   "2 hours",
			Action:      "Notify incident commander and lead analyst, assess need for executive briefing",
		},
		{
			Condition:   "severity = medium",
			NotifyRoles: `["lead_analyst","security_analyst"]`,
			TimeLimit:   "8 hours",
			Action:      "Assign to security analyst, notify lead analyst for oversight",
		},
		{
			Condition:   "severity = low",
			NotifyRoles: `["security_analyst"]`,
			TimeLimit:   "48 hours",
			Action:      "Log and assign to security analyst for review during business hours",
		},
		{
			Condition:   "data_exfiltration_confirmed",
			NotifyRoles: `["incident_commander","executive","legal","communications"]`,
			TimeLimit:   "1 hour",
			Action:      "Immediate escalation to executive team and legal, begin breach notification assessment",
		},
		{
			Condition:   "no_response_within_sla",
			NotifyRoles: `["incident_commander"]`,
			TimeLimit:   "15 minutes after SLA expiry",
			Action:      "Auto-escalate to incident commander if assigned analyst has not acknowledged",
		},
	}
}

func defaultCommTemplates() []CommTemplate {
	return []CommTemplate{
		{
			Name:     "Initial Internal Alert",
			Audience: "IR Team",
			Channel:  "email",
			Subject:  "[IR-{{incident_id}}] Security Incident — {{severity}} — {{title}}",
			Body:     "A {{severity}} security incident has been detected.\n\nTitle: {{title}}\nCategory: {{category}}\nDetected: {{detected_at}}\nAssigned To: {{assigned_to}}\n\nPlease acknowledge and begin investigation immediately.\n\nIncident Commander: {{incident_commander}}",
			SendWhen: "on detection",
		},
		{
			Name:     "Executive Briefing",
			Audience: "Executive Team",
			Channel:  "email",
			Subject:  "[CONFIDENTIAL] Security Incident Briefing — {{title}}",
			Body:     "Executive Summary:\n\nA {{severity}} security incident is currently {{status}}.\n\nBusiness Impact: {{impact_summary}}\nSystems Affected: {{affected_systems}}\nData at Risk: {{data_at_risk}}\nCurrent Actions: {{current_actions}}\nEstimated Resolution: {{estimated_resolution}}\n\nNext briefing scheduled for: {{next_briefing}}\n\nIncident Commander: {{incident_commander}}\nContact: {{commander_phone}}",
			SendWhen: "on escalation to executive",
		},
		{
			Name:     "Customer Notification",
			Audience: "Affected Customers",
			Channel:  "email",
			Subject:  "Important Security Notice from {{org_name}}",
			Body:     "Dear {{customer_name}},\n\nWe are writing to inform you of a security incident that may have affected your information.\n\nWhat Happened: {{incident_description}}\nWhat Information Was Involved: {{data_involved}}\nWhat We Are Doing: {{remediation_steps}}\nWhat You Can Do: {{customer_actions}}\n\nWe take the security of your information seriously and sincerely apologize for any concern this may cause.\n\nFor questions, please contact our dedicated support line: {{support_phone}}\n\nSincerely,\n{{org_name}} Security Team",
			SendWhen: "post-containment, as required by law",
		},
		{
			Name:     "Media Statement",
			Audience: "Press/Media",
			Channel:  "press release",
			Subject:  "{{org_name}} Statement Regarding Security Incident",
			Body:     "{{org_name}} recently became aware of a security incident affecting {{scope_description}}. Upon discovery, we immediately activated our incident response plan and engaged leading cybersecurity experts to investigate.\n\nWe are working diligently to address this matter and have notified appropriate authorities. The security of our customers' information is our top priority.\n\nWe will provide updates as our investigation progresses. For questions, please contact {{media_contact}}.",
			SendWhen: "when media inquiry received or public disclosure required",
		},
		{
			Name:     "Law Enforcement Report",
			Audience: "FBI / CISA / Local LE",
			Channel:  "formal report",
			Subject:  "Cyber Incident Report — {{org_name}} — {{date}}",
			Body:     "Reporting Organization: {{org_name}}\nContact: {{incident_commander}}, {{commander_phone}}\n\nIncident Type: {{category}}\nDate Detected: {{detected_at}}\nDate Reported: {{report_date}}\n\nSummary: {{incident_description}}\n\nSystems Affected: {{affected_systems}}\nData Compromised: {{data_involved}}\nIndicators of Compromise: {{iocs}}\n\nActions Taken: {{remediation_steps}}\n\nWe request any available threat intelligence related to this incident.",
			SendWhen: "for critical/high incidents involving criminal activity",
		},
	}
}

type detectionProcedure struct {
	Source      string   `json:"source"`
	Indicators  []string `json:"indicators"`
	Actions     []string `json:"actions"`
}

func defaultDetection() []detectionProcedure {
	return []detectionProcedure{
		{
			Source:     "SIEM/Log Monitoring",
			Indicators: []string{"Multiple failed authentication attempts", "Unusual login times or locations", "Privilege escalation events", "Large data transfers"},
			Actions:    []string{"Validate alert is not false positive", "Determine affected systems and accounts", "Classify severity per incident classification scheme", "Create incident record and notify assigned analyst"},
		},
		{
			Source:     "Endpoint Detection (EDR)",
			Indicators: []string{"Malware detection", "Suspicious process execution", "Credential dumping tools", "Lateral movement patterns"},
			Actions:    []string{"Isolate endpoint if active threat confirmed", "Collect endpoint forensic data", "Check for IOCs across other endpoints", "Escalate if multiple endpoints affected"},
		},
		{
			Source:     "User Report",
			Indicators: []string{"Phishing email received", "Suspicious system behavior", "Unauthorized access observed", "Data loss or corruption"},
			Actions:    []string{"Interview reporting user for details", "Preserve the reported artifact (email, file, URL)", "Determine if other users are affected", "Classify and assign to analyst"},
		},
		{
			Source:     "External Notification",
			Indicators: []string{"Law enforcement notification", "Vendor/partner breach notification", "Security researcher disclosure", "Dark web monitoring alert"},
			Actions:    []string{"Validate the source and credibility of the notification", "Treat as confirmed until investigation proves otherwise", "Engage legal counsel immediately", "Begin independent forensic investigation"},
		},
	}
}

type containmentStep struct {
	Phase       string   `json:"phase"`
	Actions     []string `json:"actions"`
	Decisions   []string `json:"decisions"`
}

func defaultContainment() []containmentStep {
	return []containmentStep{
		{
			Phase:     "Short-Term Containment",
			Actions:   []string{"Isolate affected systems from the network", "Block attacker IP addresses and domains", "Disable compromised accounts", "Implement emergency firewall rules", "Preserve system state for forensics before changes"},
			Decisions: []string{"Isolate individual hosts vs. network segments?", "Shut down affected systems vs. keep running for monitoring?", "Reset credentials for affected accounts vs. all accounts?"},
		},
		{
			Phase:     "Evidence Preservation",
			Actions:   []string{"Create forensic images of affected systems", "Capture volatile memory (RAM dumps)", "Export relevant logs before rotation", "Document chain of custody", "Photograph physical evidence if applicable"},
			Decisions: []string{"Engage external forensics firm?", "How long to retain evidence?", "Legal hold on relevant data?"},
		},
		{
			Phase:     "Eradication",
			Actions:   []string{"Remove malware and attacker tools", "Patch exploited vulnerabilities", "Reset all potentially compromised credentials", "Remove unauthorized accounts and access", "Verify eradication through threat hunting"},
			Decisions: []string{"Rebuild from clean image vs. clean in place?", "Scope of credential reset (targeted vs. organization-wide)?", "Third-party systems that need remediation?"},
		},
		{
			Phase:     "Recovery",
			Actions:   []string{"Restore systems from verified clean backups", "Rebuild compromised systems from known-good images", "Implement additional monitoring before reconnection", "Gradually restore network connectivity", "Validate system functionality and data integrity"},
			Decisions: []string{"Recovery priority order based on business criticality", "Validation testing before production use", "Enhanced monitoring duration post-recovery"},
		},
	}
}

type toolEntry struct {
	Category string `json:"category"`
	Tool     string `json:"tool"`
	Purpose  string `json:"purpose"`
	Owner    string `json:"owner"`
}

func defaultTools() []toolEntry {
	return []toolEntry{
		{Category: "Detection", Tool: "SIEM", Purpose: "Log aggregation, correlation, and alerting", Owner: "Security Team"},
		{Category: "Detection", Tool: "EDR Platform", Purpose: "Endpoint monitoring, detection, and response", Owner: "Security Team"},
		{Category: "Detection", Tool: "Network IDS/IPS", Purpose: "Network traffic monitoring and intrusion detection", Owner: "Network Team"},
		{Category: "Forensics", Tool: "Forensic Imaging Tool", Purpose: "Create forensic disk and memory images", Owner: "IR Team"},
		{Category: "Forensics", Tool: "Log Analysis Platform", Purpose: "Centralized log search and analysis", Owner: "IR Team"},
		{Category: "Communication", Tool: "Incident Management Platform", Purpose: "Incident tracking, timeline, and coordination", Owner: "IR Team"},
		{Category: "Communication", Tool: "Secure Communication Channel", Purpose: "Out-of-band communication during incidents", Owner: "IR Team"},
		{Category: "Recovery", Tool: "Backup System", Purpose: "System and data backup and restoration", Owner: "IT Operations"},
		{Category: "Recovery", Tool: "Configuration Management", Purpose: "Known-good system configurations for rebuild", Owner: "IT Operations"},
	}
}

type trainingRequirement struct {
	Audience  string `json:"audience"`
	Training  string `json:"training"`
	Frequency string `json:"frequency"`
}

func defaultTraining() []trainingRequirement {
	return []trainingRequirement{
		{Audience: "All Employees", Training: "Security awareness and phishing recognition", Frequency: "Annually"},
		{Audience: "All Employees", Training: "Incident reporting procedures", Frequency: "Annually"},
		{Audience: "IR Team", Training: "Incident response procedures and tools", Frequency: "Quarterly"},
		{Audience: "IR Team", Training: "Tabletop exercise participation", Frequency: "Biannually"},
		{Audience: "IR Team", Training: "Forensic analysis techniques", Frequency: "Annually"},
		{Audience: "Executive Team", Training: "Crisis communication and decision-making", Frequency: "Annually"},
		{Audience: "Executive Team", Training: "Tabletop exercise participation", Frequency: "Biannually"},
		{Audience: "IT Staff", Training: "System hardening and patching procedures", Frequency: "Quarterly"},
		{Audience: "Developers", Training: "Secure coding practices", Frequency: "Annually"},
	}
}

func defaultRegulatory(industry string) []RegulatoryRequirement {
	reqs := []RegulatoryRequirement{
		{
			Framework:   "NIST 800-171 / CMMC L2",
			Requirement: "Track, document, and report incidents to designated officials and authorities",
			Timeframe:   "72 hours to DIBCAC for incidents involving CUI",
			ReportTo:    "DIBCAC (Defense Industrial Base Cybersecurity Assessment Center)",
			ContactInfo: "https://dibnet.dod.mil",
		},
		{
			Framework:   "FBI / IC3",
			Requirement: "Report cyber crimes including ransomware, wire fraud, and data theft",
			Timeframe:   "As soon as practical",
			ReportTo:    "FBI Internet Crime Complaint Center",
			ContactInfo: "https://www.ic3.gov",
		},
		{
			Framework:   "CISA",
			Requirement: "Report significant cyber incidents affecting critical infrastructure",
			Timeframe:   "72 hours for significant incidents, 24 hours for ransom payments",
			ReportTo:    "Cybersecurity and Infrastructure Security Agency",
			ContactInfo: "https://www.cisa.gov/report",
		},
	}

	switch industry {
	case "healthcare":
		reqs = append(reqs, RegulatoryRequirement{
			Framework:   "HIPAA",
			Requirement: "Report breaches of unsecured PHI affecting 500+ individuals",
			Timeframe:   "60 days to HHS, without unreasonable delay to individuals",
			ReportTo:    "HHS Office for Civil Rights",
			ContactInfo: "https://ocrportal.hhs.gov/ocr/breach/wizard_breach.jsf",
		})
	case "financial":
		reqs = append(reqs, RegulatoryRequirement{
			Framework:   "GLBA / SEC",
			Requirement: "Report material cybersecurity incidents",
			Timeframe:   "4 business days (SEC Form 8-K for public companies)",
			ReportTo:    "SEC, relevant financial regulators",
			ContactInfo: "https://www.sec.gov/cgi-bin/browse-edgar",
		})
	case "government":
		reqs = append(reqs, RegulatoryRequirement{
			Framework:   "FISMA",
			Requirement: "Report incidents involving federal information systems",
			Timeframe:   "1 hour for major incidents to US-CERT",
			ReportTo:    "US-CERT / CISA",
			ContactInfo: "https://us-cert.cisa.gov/report",
		})
	}

	// State breach notification (generic — customer should customize per state)
	reqs = append(reqs, RegulatoryRequirement{
		Framework:   "State Breach Notification Laws",
		Requirement: "Notify affected individuals and state AG of breaches involving PII",
		Timeframe:   "Varies by state (30-90 days typical, some require 'without unreasonable delay')",
		ReportTo:    "State Attorney General, affected individuals",
		ContactInfo: "Consult legal counsel for applicable state requirements",
	})

	return reqs
}
