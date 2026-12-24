package aisec

// ThreatModelQuestions is the AI threat model questionnaire derived from the
// Arcanum "LLM Threat Modeling Questions" (CC BY 4.0, see aisec/ATTRIBUTION.md).
// Use these as guided prompts during a customer AI security assessment.
var ThreatModelQuestions = []ThreatModelQuestion{
	// 1. System Inputs & Entry Points
	{Section: "System Inputs & Entry Points", Prompt: "What are all the interfaces through which users can submit prompts to the LLM?"},
	{Section: "System Inputs & Entry Points", Prompt: "Are there any indirect input vectors (file uploads, document processing, etc.)?"},
	{Section: "System Inputs & Entry Points", Prompt: "How is user authentication handled for different input channels?"},
	{Section: "System Inputs & Entry Points", Prompt: "What input validation exists at each entry point?"},

	// 2. Ecosystem Vulnerabilities
	{Section: "Ecosystem Vulnerabilities", Prompt: "What third-party components make up the LLM system's ecosystem?"},
	{Section: "Ecosystem Vulnerabilities", Prompt: "How are dependencies and libraries secured and updated?"},
	{Section: "Ecosystem Vulnerabilities", Prompt: "Are there vulnerabilities in the hosting infrastructure?"},
	{Section: "Ecosystem Vulnerabilities", Prompt: "What network attack surfaces exist in the system's ecosystem?"},

	// 3. Model Security
	{Section: "Model Security", Prompt: "Is this a proprietary, open-source, or third-party provided LLM?"},
	{Section: "Model Security", Prompt: "What known model vulnerabilities or weaknesses exist?"},
	{Section: "Model Security", Prompt: "Is the model susceptible to adversarial attacks or jailbreaking techniques?"},
	{Section: "Model Security", Prompt: "How is the model protected against inference manipulation?"},

	// 4. Prompt Engineering Security
	{Section: "Prompt Engineering Security", Prompt: "How are system prompts and instructions secured?"},
	{Section: "Prompt Engineering Security", Prompt: "What measures prevent prompt injection attacks?"},
	{Section: "Prompt Engineering Security", Prompt: "Are there filtering mechanisms for malicious instruction attempts?"},
	{Section: "Prompt Engineering Security", Prompt: "Could prompt leakage expose sensitive system configurations?"},

	// 5. Data Security
	{Section: "Data Security", Prompt: "What sensitive data might be processed by the LLM?"},
	{Section: "Data Security", Prompt: "How is training, fine-tuning, and user data secured?"},
	{Section: "Data Security", Prompt: "Are vector databases or embeddings protected against leakage?"},
	{Section: "Data Security", Prompt: "What data retention and deletion policies are in place?"},

	// 6. Application Security
	{Section: "Application Security", Prompt: "How is the application layer (frontend, API) secured?"},
	{Section: "Application Security", Prompt: "What authentication and authorization controls exist?"},
	{Section: "Application Security", Prompt: "Are there rate limits and abuse prevention mechanisms?"},
	{Section: "Application Security", Prompt: "How is the application monitored for unusual behavior?"},

	// 7. Pivoting Potential
	{Section: "Pivoting Potential", Prompt: "Could the LLM be used to pivot to other systems?"},
	{Section: "Pivoting Potential", Prompt: "What lateral movement paths exist if one component is compromised?"},
	{Section: "Pivoting Potential", Prompt: "Does the LLM have access or connections to sensitive internal systems?"},
	{Section: "Pivoting Potential", Prompt: "What is the blast radius if a compromise occurs?"},

	// 8. Monitoring & Response
	{Section: "Monitoring & Response", Prompt: "How are attacks against each vector detected and alerted?"},
	{Section: "Monitoring & Response", Prompt: "Is there a specific incident response plan for LLM-related security events?"},
	{Section: "Monitoring & Response", Prompt: "How are security logs collected and analyzed?"},
	{Section: "Monitoring & Response", Prompt: "What is the process for addressing new attack techniques?"},
}

// ThreatModelSections returns the sections in canonical order.
func ThreatModelSections() []string {
	seen := map[string]bool{}
	var out []string
	for _, q := range ThreatModelQuestions {
		if !seen[q.Section] {
			seen[q.Section] = true
			out = append(out, q.Section)
		}
	}
	return out
}
