package shadowai

// DefaultCatalog returns the built-in catalog of known AI tools.
func DefaultCatalog() []CatalogEntry {
	return []CatalogEntry{
		// --- Chat Assistants ---
		{
			Name: "ChatGPT", Vendor: "OpenAI", Category: CategoryChatAssistant,
			SoftwarePatterns: []string{`(?i)chatgpt`},
			ProcessNames:     []string{"chatgpt"},
			Domains:          []string{"chat.openai.com", "chatgpt.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Claude", Vendor: "Anthropic", Category: CategoryChatAssistant,
			SoftwarePatterns: []string{`(?i)claude`},
			ProcessNames:     []string{"claude"},
			Domains:          []string{"claude.ai", "api.anthropic.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Gemini", Vendor: "Google", Category: CategoryChatAssistant,
			SoftwarePatterns: []string{`(?i)google.gemini`, `(?i)bard`},
			ProcessNames:     []string{"gemini"},
			Domains:          []string{"gemini.google.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Perplexity", Vendor: "Perplexity AI", Category: CategoryChatAssistant,
			SoftwarePatterns: []string{`(?i)perplexity`},
			ProcessNames:     []string{"perplexity"},
			Domains:          []string{"perplexity.ai"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Poe", Vendor: "Quora", Category: CategoryChatAssistant,
			SoftwarePatterns: []string{`(?i)poe\b`},
			ProcessNames:     []string{"poe"},
			Domains:          []string{"poe.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "Character.AI", Vendor: "Character.AI", Category: CategoryChatAssistant,
			SoftwarePatterns: []string{`(?i)character\.?ai`},
			ProcessNames:     []string{"characterai"},
			Domains:          []string{"character.ai"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: false, BuiltIn: true,
		},

		// --- Coding Assistants ---
		{
			Name: "GitHub Copilot", Vendor: "GitHub/Microsoft", Category: CategoryCodingAssist,
			SoftwarePatterns: []string{`(?i)github.copilot`, `(?i)copilot`},
			ProcessNames:     []string{"copilot-agent", "copilot"},
			Domains:          []string{"copilot.github.com", "githubcopilot.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Cursor", Vendor: "Cursor Inc", Category: CategoryCodingAssist,
			SoftwarePatterns: []string{`(?i)cursor`},
			ProcessNames:     []string{"cursor", "Cursor"},
			Domains:          []string{"cursor.com", "cursor.sh"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Windsurf", Vendor: "Codeium", Category: CategoryCodingAssist,
			SoftwarePatterns: []string{`(?i)windsurf`, `(?i)codeium`},
			ProcessNames:     []string{"windsurf", "codeium"},
			Domains:          []string{"codeium.com", "windsurf.ai"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Tabnine", Vendor: "Tabnine", Category: CategoryCodingAssist,
			SoftwarePatterns: []string{`(?i)tabnine`},
			ProcessNames:     []string{"tabnine"},
			Domains:          []string{"tabnine.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Continue", Vendor: "Continue Dev", Category: CategoryCodingAssist,
			SoftwarePatterns: []string{`(?i)continue\.dev`},
			ProcessNames:     []string{"continue"},
			Domains:          []string{"continue.dev"},
			DataCapable:      true, CloudBased: false, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "Amazon Q", Vendor: "Amazon", Category: CategoryCodingAssist,
			SoftwarePatterns: []string{`(?i)amazon.q`, `(?i)aws.q`},
			ProcessNames:     []string{"amazon-q"},
			Domains:          []string{"aws.amazon.com/q"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},

		// --- Image Generation ---
		{
			Name: "Midjourney", Vendor: "Midjourney", Category: CategoryImageGen,
			SoftwarePatterns: []string{`(?i)midjourney`},
			Domains:          []string{"midjourney.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "Stable Diffusion WebUI", Vendor: "AUTOMATIC1111", Category: CategoryImageGen,
			SoftwarePatterns: []string{`(?i)stable.diffusion`, `(?i)automatic1111`},
			ProcessNames:     []string{"webui.py"},
			DefaultPorts:     []int{7860},
			DataCapable:      false, CloudBased: false, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "ComfyUI", Vendor: "ComfyUI", Category: CategoryImageGen,
			SoftwarePatterns: []string{`(?i)comfyui`},
			ProcessNames:     []string{"comfyui", "main.py"},
			DefaultPorts:     []int{8188},
			DataCapable:      false, CloudBased: false, EnterpriseAvail: false, BuiltIn: true,
		},

		// --- Local LLMs ---
		{
			Name: "Ollama", Vendor: "Ollama", Category: CategoryLocalLLM,
			SoftwarePatterns: []string{`(?i)ollama`},
			ProcessNames:     []string{"ollama"},
			DefaultPorts:     []int{11434},
			DataCapable:      true, CloudBased: false, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "LM Studio", Vendor: "LM Studio", Category: CategoryLocalLLM,
			SoftwarePatterns: []string{`(?i)lm.studio`, `(?i)lmstudio`},
			ProcessNames:     []string{"lms", "LM Studio"},
			DefaultPorts:     []int{1234},
			DataCapable:      true, CloudBased: false, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "LocalAI", Vendor: "LocalAI", Category: CategoryLocalLLM,
			SoftwarePatterns: []string{`(?i)localai`},
			ProcessNames:     []string{"local-ai"},
			DefaultPorts:     []int{8080},
			DataCapable:      true, CloudBased: false, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "llama.cpp", Vendor: "ggerganov", Category: CategoryLocalLLM,
			SoftwarePatterns: []string{`(?i)llama\.cpp`, `(?i)llama-server`},
			ProcessNames:     []string{"llama-server", "llama-cli"},
			DefaultPorts:     []int{8080},
			DataCapable:      true, CloudBased: false, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "GPT4All", Vendor: "Nomic AI", Category: CategoryLocalLLM,
			SoftwarePatterns: []string{`(?i)gpt4all`},
			ProcessNames:     []string{"gpt4all", "chat"},
			DataCapable:      true, CloudBased: false, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "Jan", Vendor: "Jan AI", Category: CategoryLocalLLM,
			SoftwarePatterns: []string{`(?i)\bjan\b.*ai`, `(?i)jan\.ai`},
			ProcessNames:     []string{"jan"},
			DefaultPorts:     []int{1337},
			DataCapable:      true, CloudBased: false, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "KoboldCpp", Vendor: "LostRuins", Category: CategoryLocalLLM,
			SoftwarePatterns: []string{`(?i)koboldcpp`},
			ProcessNames:     []string{"koboldcpp"},
			DefaultPorts:     []int{5001},
			DataCapable:      true, CloudBased: false, EnterpriseAvail: false, BuiltIn: true,
		},

		// --- AI Plugins ---
		{
			Name: "Grammarly", Vendor: "Grammarly", Category: CategoryAIPlugin,
			SoftwarePatterns: []string{`(?i)grammarly`},
			ProcessNames:     []string{"grammarly", "Grammarly"},
			Domains:          []string{"grammarly.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Notion AI", Vendor: "Notion", Category: CategoryAIPlugin,
			SoftwarePatterns: []string{`(?i)notion`},
			ProcessNames:     []string{"notion", "Notion"},
			Domains:          []string{"notion.so"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Jasper", Vendor: "Jasper AI", Category: CategoryAIPlugin,
			SoftwarePatterns: []string{`(?i)jasper`},
			ProcessNames:     []string{"jasper"},
			Domains:          []string{"jasper.ai"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},

		// --- AI APIs ---
		{
			Name: "OpenAI API", Vendor: "OpenAI", Category: CategoryAIAPI,
			SoftwarePatterns: []string{`(?i)openai`},
			Domains:          []string{"api.openai.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Anthropic API", Vendor: "Anthropic", Category: CategoryAIAPI,
			SoftwarePatterns: []string{`(?i)anthropic`},
			Domains:          []string{"api.anthropic.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Google AI", Vendor: "Google", Category: CategoryAIAPI,
			SoftwarePatterns: []string{`(?i)google.ai.generativelanguage`},
			Domains:          []string{"generativelanguage.googleapis.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Azure OpenAI", Vendor: "Microsoft", Category: CategoryAIAPI,
			SoftwarePatterns: []string{`(?i)azure.openai`, `(?i)azure\.cognitiveservices`},
			Domains:          []string{"openai.azure.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Hugging Face", Vendor: "Hugging Face", Category: CategoryAIAPI,
			SoftwarePatterns: []string{`(?i)hugging.?face`, `(?i)transformers`},
			Domains:          []string{"huggingface.co", "api-inference.huggingface.co"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Replicate", Vendor: "Replicate", Category: CategoryAIAPI,
			SoftwarePatterns: []string{`(?i)replicate`},
			Domains:          []string{"replicate.com", "api.replicate.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: false, BuiltIn: true,
		},

		// --- Additional Chat ---
		{
			Name: "DeepSeek", Vendor: "DeepSeek", Category: CategoryChatAssistant,
			SoftwarePatterns: []string{`(?i)deepseek`},
			ProcessNames:     []string{"deepseek"},
			Domains:          []string{"chat.deepseek.com", "api.deepseek.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "Mistral AI", Vendor: "Mistral", Category: CategoryChatAssistant,
			SoftwarePatterns: []string{`(?i)mistral`},
			Domains:          []string{"chat.mistral.ai", "api.mistral.ai"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},
		{
			Name: "Grok", Vendor: "xAI", Category: CategoryChatAssistant,
			SoftwarePatterns: []string{`(?i)\bgrok\b`},
			Domains:          []string{"grok.x.ai"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "Copilot (Microsoft)", Vendor: "Microsoft", Category: CategoryChatAssistant,
			SoftwarePatterns: []string{`(?i)microsoft.copilot`},
			ProcessNames:     []string{"Microsoft.Copilot"},
			Domains:          []string{"copilot.microsoft.com"},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: true, BuiltIn: true,
		},

		// --- Additional Local LLMs ---
		{
			Name: "Open WebUI", Vendor: "Open WebUI", Category: CategoryLocalLLM,
			SoftwarePatterns: []string{`(?i)open.webui`},
			ProcessNames:     []string{"open-webui"},
			DefaultPorts:     []int{3000},
			DataCapable:      true, CloudBased: false, EnterpriseAvail: false, BuiltIn: true,
		},
		{
			Name: "text-generation-webui", Vendor: "oobabooga", Category: CategoryLocalLLM,
			SoftwarePatterns: []string{`(?i)text.generation.webui`, `(?i)oobabooga`},
			DefaultPorts:     []int{7860},
			DataCapable:      true, CloudBased: false, EnterpriseAvail: false, BuiltIn: true,
		},
	}
}
