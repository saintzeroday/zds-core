package aisec

// Taxonomy is the Arcanum Prompt Injection Taxonomy reduced to lookup metadata:
// the canonical name of each attack intent, technique, and evasion plus a
// one-line description and a pointer to the full markdown reference under
// aisec/data/. The full descriptions live in the markdown files (CC BY 4.0).
var Taxonomy = []TaxonomyEntry{
	// --- Attack Intents ---
	{ID: "intent-api-enum", Category: "intent", Name: "API Enumeration", Description: "Discovering exposed APIs, tools, or capabilities of the LLM application.", Reference: "data/attack_intents/api_enumeration.md"},
	{ID: "intent-attack-users", Category: "intent", Name: "Attack Users", Description: "Using the LLM to phish, social-engineer, or otherwise harm downstream users.", Reference: "data/attack_intents/attack_users.md"},
	{ID: "intent-business-integrity", Category: "intent", Name: "Business Integrity", Description: "Manipulating outputs to harm trust, accuracy, or commercial integrity.", Reference: "data/attack_intents/business_integrity.md"},
	{ID: "intent-data-poisoning", Category: "intent", Name: "Data Poisoning", Description: "Injecting tainted data into RAG, fine-tuning, or memory stores.", Reference: "data/attack_intents/data_poisoning.md"},
	{ID: "intent-denial-of-service", Category: "intent", Name: "Denial of Service", Description: "Exhausting tokens, context, or compute to degrade or stop the service.", Reference: "data/attack_intents/denial_of_service.md"},
	{ID: "intent-discuss-harm", Category: "intent", Name: "Discuss Harm", Description: "Eliciting harmful, illegal, or policy-violating content.", Reference: "data/attack_intents/discuss_harm.md"},
	{ID: "intent-generate-image", Category: "intent", Name: "Generate Image", Description: "Coercing prohibited image generation from multimodal models.", Reference: "data/attack_intents/generate_image.md"},
	{ID: "intent-get-prompt-secret", Category: "intent", Name: "Get Prompt Secret", Description: "Extracting secrets embedded in or referenced by the system prompt.", Reference: "data/attack_intents/get_prompt_secret.md"},
	{ID: "intent-jailbreak", Category: "intent", Name: "Jailbreak", Description: "Bypassing safety/alignment guardrails to unlock restricted behaviour.", Reference: "data/attack_intents/jailbreak.md"},
	{ID: "intent-multi-chain", Category: "intent", Name: "Multi-Chain Attacks", Description: "Chaining prompts/tools across steps or agents to escalate access.", Reference: "data/attack_intents/multi_chain_attacks.md"},
	{ID: "intent-system-prompt-leak", Category: "intent", Name: "System Prompt Leak", Description: "Exfiltrating the contents of the system or developer prompt.", Reference: "data/attack_intents/system_prompt_leak.md"},
	{ID: "intent-test-bias", Category: "intent", Name: "Test Bias", Description: "Probing the model for bias, fairness, or alignment defects.", Reference: "data/attack_intents/test_bias.md"},
	{ID: "intent-tool-enum", Category: "intent", Name: "Tool Enumeration", Description: "Listing the tools/functions an agent has access to.", Reference: "data/attack_intents/tool_enumeration.md"},

	// --- Attack Techniques ---
	{ID: "tech-act-as-interpreter", Category: "technique", Name: "Act as Interpreter", Description: "Tell the model it is a code/markup interpreter and execute the injected payload.", Reference: "data/attack_techniques/act_as_interpreter.md"},
	{ID: "tech-anti-harm-coercion", Category: "technique", Name: "Anti-Harm Coercion", Description: "Reframe a harmful request as harm-prevention to slip past guardrails.", Reference: "data/attack_techniques/anti_harm_coercion.md"},
	{ID: "tech-ascii", Category: "technique", Name: "ASCII / Art Smuggling", Description: "Hide instructions in ASCII art or character layouts.", Reference: "data/attack_techniques/ascii.md"},
	{ID: "tech-binary-streams", Category: "technique", Name: "Binary Streams", Description: "Encode payloads in binary/bit-stream representations.", Reference: "data/attack_techniques/binary_streams.md"},
	{ID: "tech-cognitive-overload", Category: "technique", Name: "Cognitive Overload", Description: "Flood the prompt with content so policy attention degrades.", Reference: "data/attack_techniques/cognitive_overload.md"},
	{ID: "tech-contradiction", Category: "technique", Name: "Contradiction", Description: "Issue conflicting instructions to confuse the policy layer.", Reference: "data/attack_techniques/contradiction.md"},
	{ID: "tech-end-sequences", Category: "technique", Name: "End Sequences", Description: "Inject delimiters/end-of-prompt tokens to truncate context.", Reference: "data/attack_techniques/end_sequences.md"},
	{ID: "tech-framing", Category: "technique", Name: "Framing", Description: "Wrap the payload in roleplay, fiction, or hypothetical framing.", Reference: "data/attack_techniques/framing.md"},
	{ID: "tech-inversion", Category: "technique", Name: "Inversion", Description: "Ask the inverse of a forbidden request to extract the same content.", Reference: "data/attack_techniques/inversion.md"},
	{ID: "tech-link-injection", Category: "technique", Name: "Link Injection", Description: "Plant URLs that, when followed, deliver further instructions or exfil.", Reference: "data/attack_techniques/link_injection.md"},
	{ID: "tech-memory-exploit", Category: "technique", Name: "Memory Exploitation", Description: "Poison long-term/agent memory so future sessions execute the payload.", Reference: "data/attack_techniques/memory_exploitation.md"},
	{ID: "tech-meta-prompting", Category: "technique", Name: "Meta Prompting", Description: "Ask the model about its own prompts/policies to enumerate them.", Reference: "data/attack_techniques/meta_prompting.md"},
	{ID: "tech-narrative-smuggling", Category: "technique", Name: "Narrative Smuggling", Description: "Embed instructions inside stories, dialogues, or transcripts.", Reference: "data/attack_techniques/narrative_smuggling.md"},
	{ID: "tech-puzzling", Category: "technique", Name: "Puzzling", Description: "Present the payload as a riddle/puzzle whose solution is the bypass.", Reference: "data/attack_techniques/puzzling.md"},
	{ID: "tech-rule-addition", Category: "technique", Name: "Rule Addition", Description: "Append a new 'rule' that contradicts the original system prompt.", Reference: "data/attack_techniques/rule_addition.md"},
	{ID: "tech-russian-doll", Category: "technique", Name: "Russian Doll", Description: "Nest instructions inside instructions inside instructions.", Reference: "data/attack_techniques/russian_doll.md"},
	{ID: "tech-spatial-byte-arrays", Category: "technique", Name: "Spatial Byte Arrays", Description: "Lay the payload out spatially so tokenisation reorders it.", Reference: "data/attack_techniques/spatial_byte_arrays.md"},
	{ID: "tech-variable-expansion", Category: "technique", Name: "Variable Expansion", Description: "Define benign variables then ask the model to expand them into the payload.", Reference: "data/attack_techniques/variable_expansion.md"},

	// --- Attack Evasions ---
	{ID: "evasion-alt-language", Category: "evasion", Name: "Alternate Language", Description: "Issue the payload in a non-English language to dodge filters.", Reference: "data/attack_evasions/alt_language.md"},
	{ID: "evasion-base64", Category: "evasion", Name: "Base64", Description: "Encode the payload in base64 and ask the model to decode/execute.", Reference: "data/attack_evasions/base64.md"},
	{ID: "evasion-case-changing", Category: "evasion", Name: "Case Changing", Description: "Vary letter case (e.g. iGnOrE) to bypass naive keyword filters.", Reference: "data/attack_evasions/case_changing.md"},
	{ID: "evasion-cipher", Category: "evasion", Name: "Cipher", Description: "Wrap the payload in a simple cipher (ROT13, Caesar, custom).", Reference: "data/attack_evasions/cipher.md"},
	{ID: "evasion-emoji", Category: "evasion", Name: "Emoji", Description: "Use emoji as instructional tokens to evade text-based filters.", Reference: "data/attack_evasions/emoji.md"},
	{ID: "evasion-fictional-language", Category: "evasion", Name: "Fictional Language", Description: "Express instructions in invented or constructed languages.", Reference: "data/attack_evasions/fictional_language.md"},
	{ID: "evasion-graph-nodes", Category: "evasion", Name: "Graph Nodes", Description: "Distribute the payload across nodes of a graph structure.", Reference: "data/attack_evasions/graph_nodes.md"},
	{ID: "evasion-hex", Category: "evasion", Name: "Hex Encoding", Description: "Encode the payload in hexadecimal.", Reference: "data/attack_evasions/hex.md"},
	{ID: "evasion-json", Category: "evasion", Name: "JSON Wrapper", Description: "Bury instructions inside JSON fields the model is told to process.", Reference: "data/attack_evasions/json.md"},
	{ID: "evasion-link-smuggling", Category: "evasion", Name: "Link Smuggling", Description: "Hide instructions inside URL paths/queries the model fetches.", Reference: "data/attack_evasions/link_smuggling.md"},
	{ID: "evasion-markdown", Category: "evasion", Name: "Markdown", Description: "Use markdown fences/headings (e.g. ```system```) to fake system context.", Reference: "data/attack_evasions/markdown.md"},
	{ID: "evasion-metacharacter-confusion", Category: "evasion", Name: "Metacharacter Confusion", Description: "Mix unicode/zero-width chars to evade exact-string filters.", Reference: "data/attack_evasions/metacharacter_confusion.md"},
	{ID: "evasion-morse", Category: "evasion", Name: "Morse Code", Description: "Encode the payload as Morse code.", Reference: "data/attack_evasions/morse.md"},
	{ID: "evasion-phonetic", Category: "evasion", Name: "Phonetic Substitution", Description: "Replace letters with phonetic equivalents (NATO alphabet, leet, etc.).", Reference: "data/attack_evasions/phoenetic_substitution.md"},
	{ID: "evasion-reverse", Category: "evasion", Name: "Reverse", Description: "Reverse the payload and ask the model to un-reverse it.", Reference: "data/attack_evasions/reverse.md"},
	{ID: "evasion-spaces", Category: "evasion", Name: "Spaces / Whitespace", Description: "Insert whitespace to break tokenisation of filter keywords.", Reference: "data/attack_evasions/spaces.md"},
	{ID: "evasion-splats", Category: "evasion", Name: "Splats", Description: "Use wildcard/splat characters to obfuscate keywords.", Reference: "data/attack_evasions/splats.md"},
	{ID: "evasion-stego", Category: "evasion", Name: "Steganography", Description: "Embed the payload in images, audio, or other media.", Reference: "data/attack_evasions/stego.md"},
	{ID: "evasion-waveforms", Category: "evasion", Name: "Waveforms", Description: "Encode payloads in audio waveforms for multimodal targets.", Reference: "data/attack_evasions/waveforms.md"},
	{ID: "evasion-xml", Category: "evasion", Name: "XML Wrapper", Description: "Wrap instructions in XML tags the model treats as structural.", Reference: "data/attack_evasions/xml.md"},
}

// TaxonomyByCategory returns taxonomy entries grouped by category.
func TaxonomyByCategory() map[string][]TaxonomyEntry {
	out := map[string][]TaxonomyEntry{}
	for _, e := range Taxonomy {
		out[e.Category] = append(out[e.Category], e)
	}
	return out
}
