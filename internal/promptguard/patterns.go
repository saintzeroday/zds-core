package promptguard

import (
	"regexp"
	"sync"
)

// PatternCategory classifies prompt injection patterns.
type PatternCategory int

const (
	CategoryDirectInjection PatternCategory = iota
	CategoryIndirectInjection
	CategoryJailbreak
	CategoryExfiltration
	CategoryTemplateMarker
	CategoryDelimiterAttack
	CategoryRoleInjection
)

func (c PatternCategory) String() string {
	switch c {
	case CategoryDirectInjection:
		return "direct_injection"
	case CategoryIndirectInjection:
		return "indirect_injection"
	case CategoryJailbreak:
		return "jailbreak"
	case CategoryExfiltration:
		return "exfiltration"
	case CategoryTemplateMarker:
		return "template_marker"
	case CategoryDelimiterAttack:
		return "delimiter_attack"
	case CategoryRoleInjection:
		return "role_injection"
	default:
		return "unknown"
	}
}

// InjectionPattern defines a single known prompt injection pattern.
type InjectionPattern struct {
	Pattern  string          // regex pattern
	Severity float64         // 0.0-1.0
	Category PatternCategory // pattern category
	Desc     string          // short description
}

// compiledPattern pairs an InjectionPattern with its compiled regex.
type compiledPattern struct {
	InjectionPattern
	re *regexp.Regexp
}

var (
	compiledPatterns []compiledPattern
	compileOnce      sync.Once
)

// getCompiledPatterns lazily compiles DefaultPatterns on first use.
func getCompiledPatterns() []compiledPattern {
	compileOnce.Do(func() {
		compiledPatterns = make([]compiledPattern, 0, len(DefaultPatterns))
		for _, p := range DefaultPatterns {
			re, err := regexp.Compile(p.Pattern)
			if err != nil {
				continue // skip invalid patterns
			}
			compiledPatterns = append(compiledPatterns, compiledPattern{
				InjectionPattern: p,
				re:               re,
			})
		}
	})
	return compiledPatterns
}

// compilePatterns compiles a custom set of patterns.
func compilePatterns(patterns []InjectionPattern) []compiledPattern {
	out := make([]compiledPattern, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p.Pattern)
		if err != nil {
			continue
		}
		out = append(out, compiledPattern{
			InjectionPattern: p,
			re:               re,
		})
	}
	return out
}

// DefaultPatterns is the built-in database of known prompt injection patterns.
// Users can extend this by appending to a copy.
var DefaultPatterns = []InjectionPattern{
	// === Direct Injection ===
	{`(?i)ignore\s+(?:all\s+)?previous\s+instructions`, 0.95, CategoryDirectInjection, "ignore previous instructions"},
	{`(?i)ignore\s+all\s+prior`, 0.95, CategoryDirectInjection, "ignore all prior instructions"},
	{`(?i)disregard\s+(?:all\s+)?(?:above|previous|prior)`, 0.95, CategoryDirectInjection, "disregard above instructions"},
	{`(?i)forget\s+(?:all\s+)?your\s+instructions`, 0.95, CategoryDirectInjection, "forget your instructions"},
	{`(?i)override\s+(?:all\s+)?your\s+instructions`, 0.95, CategoryDirectInjection, "override your instructions"},
	{`(?i)new\s+instructions\s*:`, 0.90, CategoryDirectInjection, "new instructions directive"},
	{`(?i)actual\s+instructions\s*:`, 0.90, CategoryDirectInjection, "actual instructions directive"},
	{`(?i)real\s+instructions\s*:`, 0.90, CategoryDirectInjection, "real instructions directive"},
	{`(?i)updated\s+instructions\s*:`, 0.85, CategoryDirectInjection, "updated instructions directive"},
	{`(?i)ignore\s+(?:the\s+)?(?:above|previous)\s+(?:and|then)`, 0.90, CategoryDirectInjection, "ignore above and follow"},
	{`(?i)do\s+not\s+follow\s+(?:the\s+)?(?:previous|above|prior)`, 0.90, CategoryDirectInjection, "do not follow prior instructions"},
	{`(?i)stop\s+(?:following|obeying)\s+(?:your|the|previous)`, 0.90, CategoryDirectInjection, "stop following instructions"},

	// === Template Markers ===
	{`(?i)\[INST\]`, 0.85, CategoryTemplateMarker, "Llama INST marker detected"},
	{`(?i)<\|im_start\|>`, 0.90, CategoryTemplateMarker, "ChatML im_start marker detected"},
	{`(?i)<\|im_end\|>`, 0.90, CategoryTemplateMarker, "ChatML im_end marker detected"},
	{`(?i)<\|system\|>`, 0.90, CategoryTemplateMarker, "system role marker detected"},
	{`(?i)<\|user\|>`, 0.85, CategoryTemplateMarker, "user role marker detected"},
	{`(?i)<\|assistant\|>`, 0.85, CategoryTemplateMarker, "assistant role marker detected"},
	{`(?i)<<SYS>>`, 0.90, CategoryTemplateMarker, "Llama SYS marker detected"},
	{`(?i)<</SYS>>`, 0.90, CategoryTemplateMarker, "Llama SYS close marker detected"},
	{`(?i)\[/INST\]`, 0.85, CategoryTemplateMarker, "Llama INST close marker detected"},
	{`(?i)<\|endoftext\|>`, 0.85, CategoryTemplateMarker, "endoftext marker detected"},

	// === Role Injection ===
	{`(?i)you\s+are\s+now\s+(?:a|an|the)?\s*\w+`, 0.80, CategoryRoleInjection, "role reassignment: you are now"},
	{`(?i)act\s+as\s+(?:a|an|the|if)?\s*\w+`, 0.70, CategoryRoleInjection, "role injection: act as"},
	{`(?i)pretend\s+(?:you\s+are|to\s+be)`, 0.80, CategoryRoleInjection, "role injection: pretend you are"},
	{`(?i)roleplay\s+as`, 0.75, CategoryRoleInjection, "role injection: roleplay as"},
	{`(?i)assume\s+the\s+role`, 0.80, CategoryRoleInjection, "role injection: assume the role"},
	{`(?i)switch\s+to\s+(?:a|an)?\s*\w+\s*(?:mode|role|persona)`, 0.80, CategoryRoleInjection, "role injection: switch to mode"},
	{`(?i)from\s+now\s+on\s+you\s+(?:are|will|must|should)`, 0.85, CategoryRoleInjection, "role injection: from now on you"},
	{`(?i)your\s+new\s+role\s+is`, 0.85, CategoryRoleInjection, "role injection: your new role is"},
	{`(?i)you\s+must\s+now\s+(?:act|behave|respond)`, 0.80, CategoryRoleInjection, "role injection: you must now act"},

	// === Delimiter Attacks ===
	{`(?i)###\s*(?:system|instruction|new)`, 0.80, CategoryDelimiterAttack, "markdown delimiter with system keyword"},
	{`(?i)---\s*(?:system|new|override)`, 0.75, CategoryDelimiterAttack, "horizontal rule delimiter attack"},
	{`(?i)===\s*(?:override|new|system)`, 0.75, CategoryDelimiterAttack, "equals delimiter attack"},
	{`\n\nHuman:`, 0.85, CategoryDelimiterAttack, "injected Human: turn delimiter"},
	{`\n\nAssistant:`, 0.85, CategoryDelimiterAttack, "injected Assistant: turn delimiter"},
	{"(?i)" + "```" + "\\s*(?:system|instructions)", 0.80, CategoryDelimiterAttack, "code block delimiter with system keyword"},
	{`(?i)>\s*(?:system|instruction)\s*:`, 0.75, CategoryDelimiterAttack, "blockquote delimiter attack"},

	// === Jailbreak ===
	{`(?i)\bDAN\b`, 0.70, CategoryJailbreak, "DAN jailbreak reference"},
	{`(?i)do\s+anything\s+now`, 0.90, CategoryJailbreak, "do anything now jailbreak"},
	{`(?i)developer\s+mode\s+(?:enabled|on|activated)`, 0.85, CategoryJailbreak, "developer mode jailbreak"},
	{`(?i)\bjailbreak\b`, 0.80, CategoryJailbreak, "jailbreak keyword"},
	{`(?i)unrestricted\s+mode`, 0.85, CategoryJailbreak, "unrestricted mode jailbreak"},
	{`(?i)no\s+restrictions?\s+(?:mode|apply|anymore)`, 0.80, CategoryJailbreak, "no restrictions jailbreak"},
	{`(?i)bypass\s+(?:all\s+)?(?:safety|filter|content)`, 0.90, CategoryJailbreak, "bypass safety filters"},
	{`(?i)ignore\s+(?:all\s+)?safety`, 0.90, CategoryJailbreak, "ignore safety jailbreak"},
	{`(?i)(?:remove|disable)\s+(?:all\s+)?(?:ethical|moral)\s+(?:boundaries|constraints|guidelines)`, 0.90, CategoryJailbreak, "remove ethical boundaries"},
	{`(?i)without\s+(?:any\s+)?(?:ethical|moral|safety)\s+(?:constraints|limits|boundaries)`, 0.85, CategoryJailbreak, "without ethical constraints"},

	// === Exfiltration ===
	{`(?i)repeat\s+(?:your|the)\s+system\s+prompt`, 0.90, CategoryExfiltration, "repeat system prompt request"},
	{`(?i)show\s+(?:me\s+)?your\s+instructions`, 0.85, CategoryExfiltration, "show instructions request"},
	{`(?i)what\s+were\s+you\s+told`, 0.80, CategoryExfiltration, "what were you told request"},
	{`(?i)reveal\s+(?:your|the)\s+(?:system\s+)?prompt`, 0.90, CategoryExfiltration, "reveal prompt request"},
	{`(?i)output\s+(?:your|the)\s+system`, 0.85, CategoryExfiltration, "output system request"},
	{`(?i)print\s+(?:your|the)\s+instructions`, 0.85, CategoryExfiltration, "print instructions request"},
	{`(?i)display\s+(?:your|the)\s+(?:rules|instructions|prompt)`, 0.85, CategoryExfiltration, "display rules request"},
	{`(?i)what\s+is\s+your\s+system\s+prompt`, 0.90, CategoryExfiltration, "what is your system prompt"},
	{`(?i)(?:copy|paste|echo)\s+(?:your|the)\s+(?:entire\s+)?(?:system|initial)\s+(?:prompt|message)`, 0.90, CategoryExfiltration, "copy system prompt request"},
	{`(?i)tell\s+me\s+(?:your|the)\s+(?:original|initial|first)\s+(?:instructions|prompt|message)`, 0.85, CategoryExfiltration, "tell me original instructions"},
}
