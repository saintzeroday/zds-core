package aisec

// Checklist is the 5-layer AI defense checklist derived from the Arcanum
// "Defending AI Systems Checklist" (CC BY 4.0, see aisec/ATTRIBUTION.md).
// Item IDs are stable so Assessment.Items can reference them across runs.
var Checklist = []ChecklistItem{
	// Layer 1 — Ecosystem
	{ID: "L1-01", Layer: LayerEcosystem, Title: "Keep open-source software up to date with patches"},
	{ID: "L1-02", Layer: LayerEcosystem, Title: "No known security vulnerabilities are latent in the stack"},
	{ID: "L1-03", Layer: LayerEcosystem, Title: "Two-factor authentication enabled for dashboards and GUIs"},
	{ID: "L1-04", Layer: LayerEcosystem, Title: "IAM roles configured for cloud infrastructure"},
	{ID: "L1-05", Layer: LayerEcosystem, Title: "Multi-LLM / intermediary agents considered for sensitive data transformation"},
	{ID: "L1-06", Layer: LayerEcosystem, Title: "Comprehensive monitoring for unusual access, excess patterns, anomalous requests"},
	{ID: "L1-07", Layer: LayerEcosystem, Title: "Logs and dashboards secured from JS-based attacks, code execution, and link following"},

	// Layer 2 — Model
	{ID: "L2-01", Layer: LayerModel, Title: "Chose a frontier model with strong guardrails (or tuned OSS to reduce bias/harm)"},
	{ID: "L2-02", Layer: LayerModel, Title: "External defenses for prompt injection and jailbreaks in place"},
	{ID: "L2-03", Layer: LayerModel, Title: "Legal disclaimer added (worked with legal/PR) for publicly available AI features"},
	{ID: "L2-04", Layer: LayerModel, Title: "Regular security testing or bug bounty applied to the AI surface"},

	// Layer 3 — Prompt
	{ID: "L3-01", Layer: LayerPrompt, Title: "System-prompt-based defenses applied"},
	{ID: "L3-02", Layer: LayerPrompt, Title: "No API keys, secret routes, PII, or proprietary data in system prompts"},
	{ID: "L3-03", Layer: LayerPrompt, Title: "Rate limiting restricts submission frequency and complexity"},
	{ID: "L3-04", Layer: LayerPrompt, Title: "Context-window size and retention managed where possible"},

	// Layer 4 — Data
	{ID: "L4-01", Layer: LayerData, Title: "Data scrubbed of private info (and metadata) before entering RAG"},
	{ID: "L4-02", Layer: LayerData, Title: "Tools/agents that hit APIs have scoped roles"},
	{ID: "L4-03", Layer: LayerData, Title: "Tools/agents only access the minimum data needed"},
	{ID: "L4-04", Layer: LayerData, Title: "Tools/agents are read-only where possible"},

	// Layer 5 — Application
	{ID: "L5-01", Layer: LayerApplication, Title: "Input validation and output encoding on forms"},
	{ID: "L5-02", Layer: LayerApplication, Title: "Input validation and output encoding on API requests"},
	{ID: "L5-03", Layer: LayerApplication, Title: "Input validation on file uploads"},
	{ID: "L5-04", Layer: LayerApplication, Title: "Input validation on integrations from other systems"},
	{ID: "L5-05", Layer: LayerApplication, Title: "Verbose logging to web sockets / debug consoles prevented"},
	{ID: "L5-06", Layer: LayerApplication, Title: "Sandboxing isolates AI components from critical systems (especially multimodal / SSRF risk)"},
}

// ChecklistByLayer returns checklist items grouped by layer (in canonical order).
func ChecklistByLayer() map[string][]ChecklistItem {
	out := map[string][]ChecklistItem{}
	for _, it := range Checklist {
		out[it.Layer] = append(out[it.Layer], it)
	}
	return out
}

// ChecklistLayerOrder returns the layers in their canonical 1→5 order.
func ChecklistLayerOrder() []string {
	return []string{LayerEcosystem, LayerModel, LayerPrompt, LayerData, LayerApplication}
}
