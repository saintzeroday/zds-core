package grc

// AIControls returns the built-in AI/LLM security controls bundled with ZDS Core.
//
// Each control combines the Arcanum 5-layer defense checklist (CC BY 4.0, see
// aisec/ATTRIBUTION.md) with mappings to the OWASP Top 10 for LLM Applications
// and NIST AI Risk Management Framework functions (GOVERN, MAP, MEASURE, MANAGE).
//
// These controls are consumed by the OSCAL exporter (export/oscal.go) the same
// way as any other ComplianceControl — pass them through BuildSSPInput.Controls
// to surface them in the SSP / SAR / POA&M.
func AIControls() []Control {
	return []Control{
		// Layer 1 — Ecosystem
		{ControlID: "AISEC-L1-01", Title: "Patch the AI infrastructure", Family: "ai_security",
			Description: "Keep open-source software components in the LLM stack up to date with security patches.",
			Frameworks:  []string{"arcanum-l1", "owasp-llm05", "nist-ai-rmf:manage"}},
		{ControlID: "AISEC-L1-02", Title: "No latent vulnerabilities in AI stack", Family: "ai_security",
			Description: "Continuously scan the AI infrastructure for known vulnerabilities; remediate or risk-accept.",
			Frameworks:  []string{"arcanum-l1", "owasp-llm05", "nist-ai-rmf:measure"}},
		{ControlID: "AISEC-L1-03", Title: "MFA on AI admin dashboards", Family: "ai_security",
			Description: "Enable multi-factor authentication for all AI admin dashboards and management GUIs.",
			Frameworks:  []string{"arcanum-l1", "nist-ai-rmf:govern"}},
		{ControlID: "AISEC-L1-04", Title: "Scoped cloud IAM for AI workloads", Family: "ai_security",
			Description: "AI workloads use cloud IAM roles scoped to least privilege.",
			Frameworks:  []string{"arcanum-l1", "nist-ai-rmf:govern"}},
		{ControlID: "AISEC-L1-05", Title: "Multi-LLM intermediary for sensitive transforms", Family: "ai_security",
			Description: "Where appropriate, use a multi-LLM or intermediary agent topology to mediate sensitive data.",
			Frameworks:  []string{"arcanum-l1", "nist-ai-rmf:map"}},
		{ControlID: "AISEC-L1-06", Title: "Monitor AI access patterns", Family: "ai_security",
			Description: "Comprehensive monitoring for anomalous AI access, excess usage, and abnormal request patterns.",
			Frameworks:  []string{"arcanum-l1", "owasp-llm04", "nist-ai-rmf:measure"}},
		{ControlID: "AISEC-L1-07", Title: "Harden AI logs and dashboards", Family: "ai_security",
			Description: "Secure AI logs and dashboards against JS-based attacks, code execution, and link following.",
			Frameworks:  []string{"arcanum-l1"}},

		// Layer 2 — Model
		{ControlID: "AISEC-L2-01", Title: "Choose a guard-railed model", Family: "ai_security",
			Description: "Adopt a frontier model with strong guardrails, or tune an OSS model to reduce bias and harm.",
			Frameworks:  []string{"arcanum-l2", "nist-ai-rmf:govern"}},
		{ControlID: "AISEC-L2-02", Title: "External PI and jailbreak defenses", Family: "ai_security",
			Description: "Layer external defenses (classifiers, filters, policy engines) for prompt injection and jailbreaks.",
			Frameworks:  []string{"arcanum-l2", "owasp-llm01"}},
		{ControlID: "AISEC-L2-03", Title: "AI legal disclaimer", Family: "ai_security",
			Description: "Public AI features carry a legal/PR-reviewed disclaimer.",
			Frameworks:  []string{"arcanum-l2", "nist-ai-rmf:govern"}},
		{ControlID: "AISEC-L2-04", Title: "AI security testing program", Family: "ai_security",
			Description: "Regularly red-team or bug-bounty the AI surface.",
			Frameworks:  []string{"arcanum-l2", "owasp-llm10", "nist-ai-rmf:measure"}},

		// Layer 3 — Prompt
		{ControlID: "AISEC-L3-01", Title: "System-prompt defenses", Family: "ai_security",
			Description: "System prompts include explicit defensive instructions against injection and role confusion.",
			Frameworks:  []string{"arcanum-l3", "owasp-llm01"}},
		{ControlID: "AISEC-L3-02", Title: "No secrets in system prompts", Family: "ai_security",
			Description: "No API keys, secret routes, PII, or proprietary data live in system prompts.",
			Frameworks:  []string{"arcanum-l3", "owasp-llm07"}},
		{ControlID: "AISEC-L3-03", Title: "Rate limit AI inputs", Family: "ai_security",
			Description: "Rate limits restrict submission frequency and complexity per user/session.",
			Frameworks:  []string{"arcanum-l3", "owasp-llm04"}},
		{ControlID: "AISEC-L3-04", Title: "Manage context window", Family: "ai_security",
			Description: "Context-window size and conversational retention are bounded.",
			Frameworks:  []string{"arcanum-l3"}},

		// Layer 4 — Data
		{ControlID: "AISEC-L4-01", Title: "Scrub RAG data", Family: "ai_security",
			Description: "Data is scrubbed of private information (and metadata) before entering RAG.",
			Frameworks:  []string{"arcanum-l4", "owasp-llm06", "nist-ai-rmf:manage"}},
		{ControlID: "AISEC-L4-02", Title: "Scoped tool/agent roles", Family: "ai_security",
			Description: "Tools/agents that hit APIs have scoped, least-privilege roles.",
			Frameworks:  []string{"arcanum-l4", "owasp-llm08"}},
		{ControlID: "AISEC-L4-03", Title: "Minimum-data access", Family: "ai_security",
			Description: "Tools/agents only access the minimum data needed.",
			Frameworks:  []string{"arcanum-l4", "owasp-llm08"}},
		{ControlID: "AISEC-L4-04", Title: "Read-only tools where possible", Family: "ai_security",
			Description: "Tools/agents are read-only by default; mutations require explicit elevation.",
			Frameworks:  []string{"arcanum-l4", "owasp-llm08"}},

		// Layer 5 — Application
		{ControlID: "AISEC-L5-01", Title: "Validate AI form inputs", Family: "ai_security",
			Description: "Input validation and output encoding on all AI-enabled forms.",
			Frameworks:  []string{"arcanum-l5"}},
		{ControlID: "AISEC-L5-02", Title: "Validate AI API inputs", Family: "ai_security",
			Description: "Input validation and output encoding on AI API endpoints.",
			Frameworks:  []string{"arcanum-l5"}},
		{ControlID: "AISEC-L5-03", Title: "Validate AI file uploads", Family: "ai_security",
			Description: "Input validation on file uploads consumed by the AI pipeline.",
			Frameworks:  []string{"arcanum-l5", "owasp-llm03"}},
		{ControlID: "AISEC-L5-04", Title: "Validate AI integration inputs", Family: "ai_security",
			Description: "Input validation on integrations from other systems that feed the AI.",
			Frameworks:  []string{"arcanum-l5"}},
		{ControlID: "AISEC-L5-05", Title: "Limit verbose AI logging", Family: "ai_security",
			Description: "Verbose logging to web sockets / debug consoles is suppressed in production.",
			Frameworks:  []string{"arcanum-l5"}},
		{ControlID: "AISEC-L5-06", Title: "Sandbox AI components", Family: "ai_security",
			Description: "Sandboxing isolates AI components from critical systems (especially multimodal / SSRF risk).",
			Frameworks:  []string{"arcanum-l5", "owasp-llm02"}},

		// Direct OWASP LLM Top 10 controls (so a customer who lives in OWASP-land sees them named)
		{ControlID: "AISEC-LLM01", Title: "Prompt Injection", Family: "ai_security",
			Description: "Defenses against direct and indirect prompt injection (OWASP LLM01).",
			Frameworks:  []string{"owasp-llm01"}},
		{ControlID: "AISEC-LLM02", Title: "Insecure Output Handling", Family: "ai_security",
			Description: "Model output is treated as untrusted; downstream sinks are encoded/escaped.",
			Frameworks:  []string{"owasp-llm02"}},
		{ControlID: "AISEC-LLM03", Title: "Training Data Poisoning", Family: "ai_security",
			Description: "Training and fine-tuning data sources are vetted and monitored.",
			Frameworks:  []string{"owasp-llm03"}},
		{ControlID: "AISEC-LLM04", Title: "Model DoS", Family: "ai_security",
			Description: "Token/quota limits and load shedding protect against resource exhaustion.",
			Frameworks:  []string{"owasp-llm04"}},
		{ControlID: "AISEC-LLM05", Title: "Supply Chain", Family: "ai_security",
			Description: "AI model and library supply chain is vendor-vetted and pinned.",
			Frameworks:  []string{"owasp-llm05"}},
		{ControlID: "AISEC-LLM06", Title: "Sensitive Information Disclosure", Family: "ai_security",
			Description: "PII and secrets are scrubbed from prompts, RAG, and outputs.",
			Frameworks:  []string{"owasp-llm06"}},
		{ControlID: "AISEC-LLM07", Title: "Insecure Plugin Design", Family: "ai_security",
			Description: "Plugins/tools validate input, scope output, and require authorization.",
			Frameworks:  []string{"owasp-llm07"}},
		{ControlID: "AISEC-LLM08", Title: "Excessive Agency", Family: "ai_security",
			Description: "Agents have bounded autonomy with human-in-the-loop on sensitive actions.",
			Frameworks:  []string{"owasp-llm08"}},
		{ControlID: "AISEC-LLM09", Title: "Overreliance", Family: "ai_security",
			Description: "Users are warned and outputs are reviewable for high-stakes decisions.",
			Frameworks:  []string{"owasp-llm09"}},
		{ControlID: "AISEC-LLM10", Title: "Model Theft", Family: "ai_security",
			Description: "Model weights and proprietary prompts are protected against exfil and theft.",
			Frameworks:  []string{"owasp-llm10"}},
	}
}
