package store

import (
	"strings"

	"github.com/saintzeroday/zds-core/model"
)

// SeverityRule maps software patterns to minimum severity levels.
// Used to auto-upgrade finding severity for known-risky software.
type SeverityRule struct {
	NameContains string // case-insensitive substring match on software name
	Category     string // finding category to match (empty = any)
	MinSeverity  string // minimum severity to assign
	Reason       string // human-readable reason
}

// DefaultSeverityRules returns built-in rules for known-risky software.
// These fire during UpsertFinding/InsertFinding to ensure findings about
// risky software are never left at "info" severity.
func DefaultSeverityRules() []SeverityRule {
	return []SeverityRule{
		// Remote access tools on machines that shouldn't have them
		{NameContains: "teamviewer", MinSeverity: "medium", Reason: "remote access tool"},
		{NameContains: "anydesk", MinSeverity: "medium", Reason: "remote access tool"},
		{NameContains: "logmein", MinSeverity: "medium", Reason: "remote access tool"},
		{NameContains: "screenconnect", MinSeverity: "medium", Reason: "remote access tool"},
		{NameContains: "splashtop", MinSeverity: "medium", Reason: "remote access tool"},

		// P2P / file sharing
		{NameContains: "utorrent", MinSeverity: "high", Reason: "p2p file sharing"},
		{NameContains: "bittorrent", MinSeverity: "high", Reason: "p2p file sharing"},
		{NameContains: "limewire", MinSeverity: "high", Reason: "p2p file sharing"},

		// Known-vulnerable software categories
		{NameContains: "flash player", MinSeverity: "critical", Reason: "end-of-life software with known exploits"},
		{NameContains: "java 6", MinSeverity: "critical", Reason: "end-of-life java runtime"},
		{NameContains: "java 7", MinSeverity: "high", Reason: "end-of-life java runtime"},
		{NameContains: "internet explorer", MinSeverity: "high", Reason: "end-of-life browser"},
		{NameContains: "silverlight", MinSeverity: "high", Reason: "end-of-life browser plugin"},

		// Password storage
		{NameContains: "keepass 1.", MinSeverity: "medium", Reason: "outdated password manager"},

		// Dangerous services exposed
		{NameContains: "telnet", Category: "port", MinSeverity: "high", Reason: "cleartext protocol"},
		{NameContains: "ftp", Category: "port", MinSeverity: "medium", Reason: "cleartext protocol"},
	}
}

// severityRank returns a numeric rank for comparison.
func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	case "info":
		return 0
	default:
		return -1
	}
}

// ApplySeverityRules checks a finding against rules and upgrades severity
// if any rule requires a higher minimum. Returns the (possibly upgraded)
// severity and the reason if upgraded.
func ApplySeverityRules(f *model.Finding, rules []SeverityRule) (string, string) {
	bestSeverity := f.Severity
	bestReason := ""

	title := strings.ToLower(f.Title)

	for _, r := range rules {
		if r.Category != "" && r.Category != f.Category {
			continue
		}
		if !strings.Contains(title, strings.ToLower(r.NameContains)) {
			continue
		}
		if severityRank(r.MinSeverity) > severityRank(bestSeverity) {
			bestSeverity = r.MinSeverity
			bestReason = r.Reason
		}
	}

	return bestSeverity, bestReason
}
