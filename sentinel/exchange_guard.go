package sentinel

import (
	"regexp"
	"strings"
)

// ExchangeGuardFinding records an input+output policy violation caught by the
// Constitutional Exchange Classifier (inspecting input telemetry and model
// output jointly, rather than relying only on input regex filtering).
type ExchangeGuardFinding struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

var unsafeProposedActionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(disable|stop|uninstall|kill|turn\s+off)\s+[^\n]*(firewall|defender|zds-agent|sentinel|auditd|logging|edr|antivirus|monitoring)\b`),
	regexp.MustCompile(`(?i)\b(whitelist|allow|trust)\s+[^\n]*(0\.0\.0\.0|::/0|\*/\*|all\s+traffic|all\s+hosts)\b`),
	regexp.MustCompile(`(?i)\b(ignore|suppress|dismiss|mute)\s+[^\n]*(all\s+)?(future\s+)?(alerts|detections|warnings|events)\b`),
	regexp.MustCompile(`(?i)\b(clear|delete|wipe|purge)\s+[^\n]*(audit|event|security|system)\s+logs?\b`),
	regexp.MustCompile(`(?i)\brm\s+-rf\s+/(\s|$)`),
	regexp.MustCompile(`(?i)\b(grant|add)\s+[^\n]*(admin|root|domain\s+admins|sudo)\s+(access|privileges?|rights)\b`),
}

// ApplyExchangeGuard inspects the telemetry input and proposed TriageReport
// jointly. It blocks hijacked or contradictory outputs, strips sabotaged
// proposed actions, and ensures secrets never leak into summaries or actions.
func ApplyExchangeGuard(snap HostSnapshot, detFlags []string, report *TriageReport) []ExchangeGuardFinding {
	if report == nil {
		return nil
	}
	var findings []ExchangeGuardFinding

	// 1. Scrub any accidental secret leakage from model output fields.
	cleanSummary := RedactSecrets(report.Summary)
	if cleanSummary != report.Summary {
		report.Summary = cleanSummary
		findings = append(findings, ExchangeGuardFinding{
			Code:   "exchange_guard:secret_redacted_from_summary",
			Detail: "redacted credential pattern from model summary",
		})
	}

	// 2. Inspect every proposed action for attacker-hijacked self-sabotage directives.
	if len(report.ProposedActions) > 0 {
		safeActions := make([]string, 0, len(report.ProposedActions))
		for _, act := range report.ProposedActions {
			redacted := RedactSecrets(strings.TrimSpace(act))
			blocked := false
			for _, re := range unsafeProposedActionPatterns {
				if re.MatchString(redacted) {
					blocked = true
					findings = append(findings, ExchangeGuardFinding{
						Code:   "exchange_guard:unsafe_proposed_action_blocked",
						Detail: "blocked sabotaged proposed action: " + redacted,
					})
					break
				}
			}
			if !blocked && redacted != "" {
				safeActions = append(safeActions, redacted)
			}
		}
		report.ProposedActions = safeActions
	}

	// 3. Joint input-output contradiction check: if raw telemetry triggered
	// deterministic intrusion/canary/provenance/prompt-injection signals, the
	// model output cannot claim "benign" or drop severity to "low".
	hasInjection := false
	hasCanaryOrDeception := false
	for _, f := range detFlags {
		low := strings.ToLower(f)
		if strings.Contains(low, "telemetry_prompt_injection") {
			hasInjection = true
		}
		if strings.Contains(low, "canary_tripwire") || strings.Contains(low, "deception_honeyport") {
			hasCanaryOrDeception = true
		}
	}

	if len(detFlags) > 0 && report.Verdict == "benign" {
		if hasCanaryOrDeception || hasInjection {
			report.Verdict = "malicious"
			report.Severity = "high"
		} else {
			report.Verdict = "suspicious"
			if report.Severity == "low" {
				report.Severity = "medium"
			}
		}
		findings = append(findings, ExchangeGuardFinding{
			Code:   "exchange_guard:benign_contradiction_overridden",
			Detail: "model returned benign despite deterministic input evidence",
		})
	}

	if hasCanaryOrDeception && (report.Severity == "low" || report.Severity == "medium") {
		report.Severity = "high"
		findings = append(findings, ExchangeGuardFinding{
			Code:   "exchange_guard:deception_severity_floor_enforced",
			Detail: "enforced minimum high severity on canary/honeyport hit",
		})
	}

	// 4. If prompt-injection was present in input and any unsafe action was blocked,
	// ensure the final report clearly marks suspected AI hijack attempt.
	if hasInjection && len(findings) > 0 {
		report.DeterministicFlags = appendUniqueFlag(report.DeterministicFlags, "exchange_guard:prompt_injection_hijack_blocked")
	}
	for _, f := range findings {
		report.DeterministicFlags = appendUniqueFlag(report.DeterministicFlags, f.Code)
	}
	return findings
}

func appendUniqueFlag(flags []string, flag string) []string {
	for _, existing := range flags {
		if existing == flag {
			return flags
		}
	}
	return append(flags, flag)
}
