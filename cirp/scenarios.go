package cirp

// DefaultScenarios returns pre-built tabletop exercise scenarios.
func DefaultScenarios() []Scenario {
	return []Scenario{
		ransomwareScenario(),
		dataBreachScenario(),
		insiderThreatScenario(),
		phishingBECScenario(),
		supplyChainScenario(),
		ddosScenario(),
	}
}

func ransomwareScenario() Scenario {
	return Scenario{
		Title:           "Ransomware Attack — Credential Theft to Encryption",
		Description:     "A threat actor gains initial access via compromised VPN credentials, moves laterally through the network, exfiltrates sensitive data, and deploys ransomware across critical systems. The organization must detect, contain, and recover while managing communications and a ransom demand.",
		Category:        CategoryRansomware,
		Difficulty:      DifficultyIntermediate,
		DurationMinutes: 120,
		ObjectivesJSON:  `["Test detection and escalation procedures","Evaluate containment decision-making under pressure","Assess communication with leadership and external parties","Validate backup and recovery procedures","Practice ransom payment decision process"]`,
		IsTemplate:      true,
		Injects: []Inject{
			{
				InjectNumber: 1,
				Title:        "Unusual VPN Activity Detected",
				Description:  "Your SIEM alerts on multiple failed VPN login attempts from an unusual geographic location (Eastern Europe) for a senior IT administrator account. After 12 failed attempts, one successful login occurs at 2:47 AM local time. The admin is not on call and has no travel scheduled.",
				DelayMinutes: 0,
				Phase:        PhaseDetection,
				QuestionsJSON: `["Who should be notified first?","What immediate actions would you take regarding the VPN session?","How would you verify whether this is legitimate activity?","What logs would you pull and from which systems?"]`,
				ExpectedJSON:  `["Terminate the active VPN session","Contact the account owner to verify","Check for MFA bypass or token theft","Alert SOC/IR team","Begin collecting VPN, AD, and endpoint logs"]`,
			},
			{
				InjectNumber: 2,
				Title:        "Lateral Movement Indicators",
				Description:  "Investigation reveals the compromised VPN account has been used to access 14 internal servers over the past 3 hours using RDP and PsExec. Unusual PowerShell commands have been executed on the domain controller, including reconnaissance of AD group memberships and trust relationships. Endpoint detection shows Mimikatz artifacts on two workstations.",
				DelayMinutes: 15,
				Phase:        PhaseAnalysis,
				QuestionsJSON: `["How do you classify the severity of this incident now?","What is your containment strategy — do you isolate individual hosts or segments?","Should you disable the compromised account? What about other privileged accounts?","Who needs to be informed at this stage — leadership, legal, customers?","How do you preserve forensic evidence while containing the threat?"]`,
				ExpectedJSON:  `["Escalate to critical severity","Disable compromised account and reset credentials","Isolate affected servers from the network","Engage forensics to image affected systems","Brief incident commander and executive leadership","Begin scoping the extent of compromise"]`,
			},
			{
				InjectNumber: 3,
				Title:        "Data Exfiltration Discovered",
				Description:  "Network monitoring reveals 47 GB of data was transferred to an external cloud storage service over the past 6 hours via an encrypted tunnel. The data appears to include customer PII, financial records, and proprietary source code. The exfiltration used a legitimate cloud sync tool installed on a compromised server to avoid detection.",
				DelayMinutes: 30,
				Phase:        PhaseContainment,
				QuestionsJSON: `["How does data exfiltration change your response strategy?","What regulatory reporting obligations are triggered?","How do you determine exactly what data was taken?","Should you engage external counsel now?","How do you communicate this to the board and customers?"]`,
				ExpectedJSON:  `["Block outbound connections to the cloud storage service","Engage legal counsel for breach notification requirements","Begin data classification of exfiltrated files","Notify executive leadership of potential data breach","Document chain of custody for all evidence","Assess regulatory reporting timelines (72 hours for many frameworks)"]`,
			},
			{
				InjectNumber: 4,
				Title:        "Ransomware Deployed",
				Description:  "At 6:15 AM, ransomware begins encrypting file shares, databases, and application servers across the organization. A ransom note demands $2.5 million in cryptocurrency within 72 hours, threatening to publish the exfiltrated data on a leak site. 60% of servers are encrypted within 30 minutes. Your ERP system, email, and customer portal are down.",
				DelayMinutes: 45,
				Phase:        PhaseContainment,
				QuestionsJSON: `["What is your immediate priority — containment or recovery?","How do you stop the ransomware from spreading to remaining systems?","What is your position on paying the ransom?","How do you communicate with employees, customers, and partners?","What is your business continuity plan for the next 48 hours?"]`,
				ExpectedJSON:  `["Isolate all remaining unaffected systems immediately","Shut down network segments to stop propagation","Activate business continuity plan","Issue internal all-hands communication","Engage ransomware negotiation firm if considering payment","Contact FBI/CISA for reporting and assistance","Do NOT pay ransom without legal and executive approval"]`,
			},
			{
				InjectNumber: 5,
				Title:        "Media Inquiry and Customer Impact",
				Description:  "A journalist from a major news outlet emails your communications team stating they have been contacted by the threat actor group and have seen samples of exfiltrated data. They are running a story in 4 hours and want a comment. Meanwhile, your customer support lines are flooded with calls from clients unable to access their accounts. Your largest customer (30% of revenue) demands an immediate briefing.",
				DelayMinutes: 60,
				Phase:        PhaseEradication,
				QuestionsJSON: `["Who handles the media response and what do you say?","How do you prioritize customer communications?","What information can you share and what must you withhold?","How do you handle the key customer briefing?","What legal considerations affect your public statements?"]`,
				ExpectedJSON:  `["Activate crisis communications plan","Prepare holding statement reviewed by legal","Brief key customer with facts known so far","Establish customer communication channel (status page, email)","Coordinate media response through single spokesperson","Document all external communications for legal record"]`,
			},
			{
				InjectNumber: 6,
				Title:        "Recovery Decision Point",
				Description:  "Your IT team confirms that backups from 18 hours ago are clean and available for 80% of affected systems. The remaining 20% (including the ERP database) have backups that are 5 days old. Full recovery from backup is estimated at 72-96 hours. The threat actor has reduced their ransom demand to $800,000 and extended the deadline by 24 hours. Your cyber insurance carrier says payment would be covered but recommends against it.",
				DelayMinutes: 80,
				Phase:        PhaseRecovery,
				QuestionsJSON: `["Do you pay the ransom or recover from backups?","What is your recovery prioritization — which systems come back first?","How do you ensure recovered systems are clean before reconnecting?","What is the financial impact of 72-96 hours of downtime vs. ransom payment?","How do you validate data integrity after recovery?"]`,
				ExpectedJSON:  `["Prioritize recovery based on business criticality","Recover to isolated network segment first, validate, then reconnect","Rebuild domain controllers from scratch — never trust post-compromise","Implement additional monitoring before bringing systems online","Document recovery timeline and decisions for post-incident review","Work with insurance carrier on coverage regardless of payment decision"]`,
			},
			{
				InjectNumber: 7,
				Title:        "Post-Incident Review",
				Description:  "Systems are restored after 84 hours of downtime. The threat actor published a small sample of data but not the full dataset. Law enforcement has been engaged. The board wants a full post-incident briefing in 48 hours. Your insurance carrier needs a detailed incident report. Three employees have submitted complaints about working conditions during the incident.",
				DelayMinutes: 100,
				Phase:        PhasePostIncident,
				QuestionsJSON: `["What goes into your post-incident report for the board?","What are your top 3 lessons learned?","What security improvements will you implement?","How do you handle the employee complaints?","What changes to the CIRP are needed based on this exercise?","How do you verify the threat actor no longer has access?"]`,
				ExpectedJSON:  `["Conduct formal lessons-learned session with all participants","Document root cause analysis","Update CIRP based on gaps identified","Implement additional security controls (MFA enforcement, network segmentation)","Provide employee support and address working condition concerns","Schedule threat hunt to verify no persistent access","Update backup and recovery procedures","Plan follow-up tabletop in 6 months"]`,
			},
		},
	}
}

func dataBreachScenario() Scenario {
	return Scenario{
		Title:           "Data Breach — Web Application Compromise",
		Description:     "An attacker exploits a SQL injection vulnerability in a customer-facing web application to access a database containing PII for 50,000 customers. The breach is discovered through a third-party notification.",
		Category:        CategoryDataBreach,
		Difficulty:      DifficultyIntermediate,
		DurationMinutes: 90,
		ObjectivesJSON:  `["Test breach detection from external notification","Evaluate data classification and impact assessment","Practice regulatory notification procedures","Assess customer communication strategy"]`,
		IsTemplate:      true,
		Injects: []Inject{
			{
				InjectNumber: 1,
				Title:        "Third-Party Breach Notification",
				Description:  "You receive an email from a cybersecurity researcher who discovered a paste on a dark web forum containing what appears to be customer records from your organization — names, emails, phone numbers, and partial SSNs. The paste includes 500 sample records and claims to have 50,000 total. The researcher provides screenshots and a link (which you should NOT click).",
				DelayMinutes: 0,
				Phase:        PhaseDetection,
				QuestionsJSON: `["How do you validate this report is credible?","Who is your first call?","How do you determine the source of the breach?","What immediate containment actions do you take?"]`,
				ExpectedJSON:  `["Verify sample records against your database without accessing dark web link","Alert IR team and incident commander","Engage legal counsel immediately","Begin forensic analysis of web application logs","Check WAF and IDS logs for SQL injection signatures"]`,
			},
			{
				InjectNumber: 2,
				Title:        "Vulnerability Confirmed",
				Description:  "Forensic analysis confirms a SQL injection vulnerability in the customer portal login page. WAF logs show exploitation began 3 weeks ago. The attacker extracted the full customers table including names, emails, phone numbers, SSN (last 4 digits), and hashed passwords. No financial data was accessed. The vulnerable code was deployed in a recent update that bypassed security review.",
				DelayMinutes: 15,
				Phase:        PhaseAnalysis,
				QuestionsJSON: `["How do you scope the full impact?","What regulatory frameworks require notification and in what timeframe?","How do you patch the vulnerability without alerting the attacker?","What additional systems could be compromised through the same vector?"]`,
				ExpectedJSON:  `["Patch the SQLi vulnerability immediately","Audit all web applications for similar vulnerabilities","Determine if hashed passwords are crackable (algorithm strength)","Map regulatory requirements: state breach laws, CMMC, HIPAA if applicable","Begin preparing breach notification letters","Force password reset for all affected accounts"]`,
			},
			{
				InjectNumber: 3,
				Title:        "Regulatory Notification Deadline",
				Description:  "Legal counsel confirms breach notification is required under state law within 60 days for 50,000 affected individuals. Your organization operates across 12 states, each with different breach notification laws. The most restrictive state requires notification within 30 days. You also need to notify the state attorney general in 3 states. If any affected individuals are EU residents, GDPR 72-hour notification applies.",
				DelayMinutes: 30,
				Phase:        PhaseContainment,
				QuestionsJSON: `["How do you determine which individuals are in which jurisdictions?","What goes in the notification letter?","Do you offer credit monitoring? For how long?","How do you handle the potential GDPR requirement?","What is your media strategy if this becomes public during notification?"]`,
				ExpectedJSON:  `["Map affected individuals to jurisdictions using address data","Draft notification letter reviewed by legal (per-state variations)","Offer 12-24 months credit monitoring","Set up dedicated call center for affected individuals","File state AG notifications where required","Assess GDPR applicability and notify relevant DPA if needed"]`,
			},
			{
				InjectNumber: 4,
				Title:        "Process Improvement",
				Description:  "The breach has been contained and notifications sent. Leadership wants to know how this happened and how to prevent it. The root cause was a code deployment that skipped security review due to a 'hot fix' process. The developer who wrote the vulnerable code had no secure coding training.",
				DelayMinutes: 50,
				Phase:        PhasePostIncident,
				QuestionsJSON: `["What process changes prevent this from recurring?","How do you rebuild customer trust?","What security investments are needed?","How does this affect your CIRP going forward?"]`,
				ExpectedJSON:  `["Mandate security review for ALL code deployments including hot fixes","Implement automated SAST/DAST in CI/CD pipeline","Require secure coding training for all developers","Update CIRP with lessons learned","Schedule penetration test within 30 days","Review and strengthen WAF rules"]`,
			},
		},
	}
}

func insiderThreatScenario() Scenario {
	return Scenario{
		Title:           "Insider Threat — Departing Employee Data Theft",
		Description:     "A senior engineer who recently gave two weeks notice is discovered downloading large volumes of proprietary data. The situation involves HR, legal, and technical investigation while maintaining operational security.",
		Category:        CategoryInsiderThreat,
		Difficulty:      DifficultyAdvanced,
		DurationMinutes: 90,
		ObjectivesJSON:  `["Test insider threat detection procedures","Practice coordination between IT, HR, and Legal","Evaluate evidence preservation under legal constraints","Assess communication handling with the insider still employed"]`,
		IsTemplate:      true,
		Injects: []Inject{
			{
				InjectNumber: 1,
				Title:        "DLP Alert on Large Download",
				Description:  "Your DLP system flags a senior engineer who downloaded 12 GB of files from the engineering file share to a personal USB drive over the past 2 days. The engineer submitted their resignation last week and has 8 days remaining. The downloaded files include product roadmaps, source code, customer lists, and pricing models. The engineer has accepted a position at a direct competitor.",
				DelayMinutes: 0,
				Phase:        PhaseDetection,
				QuestionsJSON: `["Who do you notify first — IT security, HR, or Legal?","Do you confront the employee immediately or investigate quietly?","How do you preserve evidence without tipping off the employee?","What are the legal implications of monitoring the employee's activity?"]`,
				ExpectedJSON:  `["Alert legal counsel before any action","Coordinate with HR on employment law constraints","Do NOT confront employee yet — investigate first","Increase monitoring on the employee's accounts","Image the employee's workstation covertly if possible","Review the employee's NDA and non-compete agreements"]`,
			},
			{
				InjectNumber: 2,
				Title:        "Expanded Investigation Findings",
				Description:  "Forensic review of the engineer's email reveals they sent 3 archives of source code to a personal Gmail account over the past month. Cloud access logs show they downloaded the entire customer database from your CRM 4 days ago. They also accessed the salary spreadsheet for the engineering department — something outside their normal access. The engineer's manager was unaware of any of this activity.",
				DelayMinutes: 15,
				Phase:        PhaseAnalysis,
				QuestionsJSON: `["How does the scope of data theft change your response?","Should you terminate the employee immediately or let the notice period continue?","What legal actions are available to you?","How do you handle the access control failure that allowed CRM and salary access?"]`,
				ExpectedJSON:  `["Consult legal on immediate termination vs. continued monitoring","Preserve all email and cloud access logs","Prepare forensic report for potential litigation","Review and restrict the employee's access immediately","Assess whether stolen data includes regulated PII","Prepare cease-and-desist letter for the employee and competitor"]`,
			},
			{
				InjectNumber: 3,
				Title:        "Termination and Recovery",
				Description:  "Legal recommends immediate termination. HR has prepared the paperwork. You need to execute the termination, recover company property, and secure all access — while the employee is currently logged in and working remotely from home.",
				DelayMinutes: 30,
				Phase:        PhaseContainment,
				QuestionsJSON: `["How do you coordinate the termination of a remote employee?","In what order do you revoke access — email, VPN, SSO, badge?","How do you recover the USB drive and personal device data?","What do you tell the employee's team?"]`,
				ExpectedJSON:  `["Schedule HR call and IT access revocation simultaneously","Revoke all access the moment HR call begins (VPN first, then SSO, email, badge)","Remote wipe company-managed devices","Send legal demand for return of all company data and USB drive","Brief the employee's team with minimal details approved by legal","Document everything for potential litigation"]`,
			},
			{
				InjectNumber: 4,
				Title:        "Post-Incident Controls",
				Description:  "The employee has been terminated. Their attorney responds that the USB drive was 'accidentally destroyed.' The competitor announces a product suspiciously similar to your roadmap 3 months later.",
				DelayMinutes: 50,
				Phase:        PhasePostIncident,
				QuestionsJSON: `["What legal remedies do you pursue?","How do you prevent this scenario in the future?","What access control changes are needed?","How do you update your CIRP for insider threats?"]`,
				ExpectedJSON:  `["Engage litigation counsel for trade secret theft claim","Implement automated DLP alerts for large downloads by departing employees","Restrict access based on role — no CRM access for engineers","Implement USB port controls","Add insider threat detection to SOC monitoring","Update offboarding procedure with security checklist","Add insider threat scenario to CIRP"]`,
			},
		},
	}
}

func phishingBECScenario() Scenario {
	return Scenario{
		Title:           "Business Email Compromise — CEO Fraud Wire Transfer",
		Description:     "An attacker compromises the CFO's email account through a spear phishing campaign and uses it to authorize a fraudulent wire transfer. The scenario tests financial controls, email security, and executive communication.",
		Category:        CategoryBEC,
		Difficulty:      DifficultyBeginner,
		DurationMinutes: 60,
		ObjectivesJSON:  `["Test phishing detection and response","Evaluate financial authorization controls","Practice executive communication during compromise","Assess email security incident procedures"]`,
		IsTemplate:      true,
		Injects: []Inject{
			{
				InjectNumber: 1,
				Title:        "Suspicious Wire Transfer Request",
				Description:  "The accounts payable clerk receives an email from the CFO's email address requesting an urgent wire transfer of $185,000 to a new vendor for a 'confidential acquisition.' The email says to process it today and not to discuss it with anyone else. The CFO is traveling internationally and is difficult to reach. The email appears to come from the CFO's actual email address, not a lookalike domain.",
				DelayMinutes: 0,
				Phase:        PhaseDetection,
				QuestionsJSON: `["What red flags should the AP clerk recognize?","What is the verification procedure for wire transfers?","How does the clerk escalate without processing the payment?","What if the CFO's email account is actually compromised?"]`,
				ExpectedJSON:  `["Do NOT process the wire transfer","Verify through out-of-band communication (phone call, in-person)","Alert IT security about potential email compromise","Flag the urgency and secrecy requests as social engineering indicators","Escalate to AP manager and controller"]`,
			},
			{
				InjectNumber: 2,
				Title:        "Email Compromise Confirmed",
				Description:  "IT security investigates and confirms the CFO's email account has been compromised. The attacker gained access via a phishing email that harvested credentials 5 days ago. Mailbox audit logs show the attacker has been reading emails for 5 days, set up inbox rules to hide their activity, and sent 3 other fraudulent emails to vendors requesting bank account changes.",
				DelayMinutes: 10,
				Phase:        PhaseContainment,
				QuestionsJSON: `["What immediate actions do you take on the CFO's account?","How do you determine if any fraudulent payments were already processed?","How do you notify affected vendors without causing panic?","What do you tell the CFO?"]`,
				ExpectedJSON:  `["Reset CFO's password and revoke all active sessions immediately","Remove attacker's inbox rules","Enable MFA if not already active","Audit all outbound emails for the past 5 days","Contact bank to flag/reverse any suspicious transfers","Notify affected vendors through verified channels","Brief CFO via phone on the situation"]`,
			},
			{
				InjectNumber: 3,
				Title:        "Financial Impact Assessment",
				Description:  "Investigation reveals one of the 3 fraudulent vendor bank change requests was processed 2 days ago, redirecting a $67,000 payment to the attacker's account. The bank says recovery is unlikely as funds were moved internationally within hours. The attacker also accessed board meeting minutes, M&A documents, and salary data through the CFO's email.",
				DelayMinutes: 25,
				Phase:        PhaseRecovery,
				QuestionsJSON: `["How do you attempt to recover the funds?","What reporting is required for wire fraud?","How does access to M&A documents affect the business?","What controls prevent this in the future?"]`,
				ExpectedJSON:  `["File IC3 complaint with FBI for wire fraud","Contact receiving bank for fund recovery attempt","Assess materiality of accessed confidential documents","Implement dual-approval for all wire transfers and vendor bank changes","Deploy anti-phishing controls (DMARC, email authentication)","Mandate MFA on all executive accounts","Conduct organization-wide phishing awareness training"]`,
			},
		},
	}
}

func supplyChainScenario() Scenario {
	return Scenario{
		Title:           "Supply Chain Compromise — Managed Service Provider Breach",
		Description:     "Your managed service provider (MSP) notifies you of a breach in their remote management platform. The attacker had access to your systems through the MSP's tools for an unknown period. The scenario tests third-party risk response and trust boundary evaluation.",
		Category:        CategorySupplyChain,
		Difficulty:      DifficultyAdvanced,
		DurationMinutes: 120,
		ObjectivesJSON:  `["Test third-party incident notification response","Evaluate trust boundary assessment","Practice coordinated response with external party","Assess impact scoping when access path is indirect"]`,
		IsTemplate:      true,
		Injects: []Inject{
			{
				InjectNumber: 1,
				Title:        "MSP Breach Notification",
				Description:  "Your MSP sends an urgent email stating they discovered unauthorized access to their remote monitoring and management (RMM) platform. The attacker had administrative access to the RMM for an estimated 2-4 weeks. The RMM has agent-level access on 85 of your servers and workstations. The MSP is still investigating and cannot confirm whether your environment was accessed.",
				DelayMinutes: 0,
				Phase:        PhaseDetection,
				QuestionsJSON: `["What is your immediate response to this notification?","Do you trust the MSP's assessment of the situation?","How do you independently verify if your environment was accessed?","Should you disconnect the RMM agents immediately?"]`,
				ExpectedJSON:  `["Treat this as a confirmed incident in your environment until proven otherwise","Disable or isolate RMM agent connections immediately","Begin independent forensic analysis of systems with RMM agents","Demand detailed information from MSP: timeline, IOCs, affected systems","Activate IR team and notify leadership","Review MSP contract for breach notification and liability terms"]`,
			},
			{
				InjectNumber: 2,
				Title:        "Indicators of Compromise Found",
				Description:  "Your forensic analysis reveals the RMM agent was used to execute commands on 12 of your 85 managed systems. The commands include network reconnaissance, credential harvesting, and deployment of a reverse shell backdoor. Three domain admin accounts show evidence of compromise. The MSP confirms other customers are also affected but won't share details.",
				DelayMinutes: 20,
				Phase:        PhaseAnalysis,
				QuestionsJSON: `["How do you scope the full impact when the entry point was a trusted tool?","What systems do you prioritize for investigation?","How do you handle the compromised domain admin accounts?","What is your communication strategy with the MSP?"]`,
				ExpectedJSON:  `["Assume all 85 RMM-managed systems are potentially compromised","Reset ALL domain admin credentials immediately","Hunt for reverse shell backdoors across the environment","Engage external forensics firm (independent from MSP)","Demand MSP share IOCs under mutual NDA","Assess whether to terminate MSP relationship"]`,
			},
			{
				InjectNumber: 3,
				Title:        "Business Decision — MSP Relationship",
				Description:  "The MSP's incident response is slow and they are not sharing adequate information. Your own investigation confirms the backdoor was used to access your financial database and customer CRM. The MSP's contract requires 90 days notice for termination. You have no in-house capability to manage the systems the MSP handles. Migrating to a new MSP will take 4-6 months.",
				DelayMinutes: 45,
				Phase:        PhaseContainment,
				QuestionsJSON: `["Do you terminate the MSP relationship?","How do you manage IT operations during a transition?","What legal actions do you take against the MSP?","How do you prevent supply chain compromises in the future?"]`,
				ExpectedJSON:  `["Begin MSP transition planning immediately regardless of contract terms","Consult legal on contract breach and liability","Implement compensating controls for MSP-managed systems","Establish direct monitoring of all systems previously managed by MSP","Add supply chain risk assessment to vendor management program","Require MFA and least-privilege access for all third-party tools","Add supply chain compromise scenario to CIRP"]`,
			},
		},
	}
}

func ddosScenario() Scenario {
	return Scenario{
		Title:           "DDoS Attack — Customer-Facing Services",
		Description:     "A sustained DDoS attack targets your customer-facing web services during peak business hours. The attack escalates in sophistication and is accompanied by a ransom demand. The scenario tests availability response and business continuity.",
		Category:        CategoryDDoS,
		Difficulty:      DifficultyBeginner,
		DurationMinutes: 60,
		ObjectivesJSON:  `["Test DDoS detection and initial response","Evaluate ISP and CDN coordination","Practice business continuity during extended outage","Assess ransom demand decision-making"]`,
		IsTemplate:      true,
		Injects: []Inject{
			{
				InjectNumber: 1,
				Title:        "Service Degradation Detected",
				Description:  "At 10:15 AM during peak business hours, monitoring alerts show response times for your customer portal increasing from 200ms to 8 seconds. Within 10 minutes, the portal becomes completely unresponsive. Your network team identifies a volumetric DDoS attack at approximately 40 Gbps targeting your public IP range. Customer support calls spike 500%.",
				DelayMinutes: 0,
				Phase:        PhaseDetection,
				QuestionsJSON: `["Is this a DDoS attack or an infrastructure failure? How do you confirm?","Who do you contact first — ISP, CDN provider, or internal team?","What immediate mitigation options do you have?","How do you communicate with customers?"]`,
				ExpectedJSON:  `["Confirm DDoS via traffic analysis (source diversity, packet patterns)","Contact ISP for upstream filtering","Activate CDN/DDoS mitigation service","Post status page update for customers","Brief leadership on business impact","Begin documenting timeline for incident report"]`,
			},
			{
				InjectNumber: 2,
				Title:        "Attack Escalation and Ransom Demand",
				Description:  "The attack intensifies to 120 Gbps and shifts to application-layer (Layer 7) attacks that bypass your initial volumetric filtering. You receive an email demanding 10 Bitcoin ($450,000) to stop the attack, with a 24-hour deadline. The attacker demonstrates sophistication by listing your specific web servers by hostname. Your ISP's basic DDoS protection is overwhelmed.",
				DelayMinutes: 15,
				Phase:        PhaseContainment,
				QuestionsJSON: `["How does the ransom demand change your response?","What Layer 7 mitigation options do you have?","Should you engage law enforcement?","What is the business impact of extended downtime vs. payment?"]`,
				ExpectedJSON:  `["Do NOT pay the ransom","Engage specialized DDoS mitigation provider","Report to FBI/IC3","Implement application-layer filtering rules","Consider geographic IP blocking if attack sources are concentrated","Activate business continuity plan for alternate service delivery","Preserve ransom email as evidence"]`,
			},
			{
				InjectNumber: 3,
				Title:        "Recovery and Hardening",
				Description:  "After 6 hours, the DDoS mitigation service successfully filters the attack. Services are restored but intermittent. The attacker sends a follow-up email threatening a second attack next week. Your sales team reports two enterprise customers threatening to leave due to the outage.",
				DelayMinutes: 35,
				Phase:        PhaseRecovery,
				QuestionsJSON: `["How do you prepare for the threatened follow-up attack?","What permanent DDoS protections do you implement?","How do you retain the threatened customers?","What goes in your post-incident report?"]`,
				ExpectedJSON:  `["Implement always-on DDoS protection (not just reactive)","Review and harden all public-facing infrastructure","Negotiate DDoS protection SLA with mitigation provider","Prepare customer communications with SLA commitment","Conduct architecture review for DDoS resilience","Update CIRP with DDoS-specific playbook","Brief board on investment needed for infrastructure hardening"]`,
			},
		},
	}
}
