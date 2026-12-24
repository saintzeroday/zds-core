package appsec

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var (
	ghUsesRe       = regexp.MustCompile(`(?i)^\s*-?\s*uses:\s*["']?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#"'` + "`" + `]+)`)
	ghFullSHARe    = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	ghWriteAllRe   = regexp.MustCompile(`(?i)^\s*permissions:\s*write-all\b`)
	npmLifecycleRe = regexp.MustCompile(`(?i)(curl|wget|bash\s+-c|powershell|pwsh|eval\(|base64|npm_token|github_token|aws_secret_access_key|\.npmrc|\.pypirc|gh\s+repo\s+create)`)
)

// AuditGitHubWorkflow inspects a GitHub Actions workflow YAML file for 2026
// CI/CD supply-chain risks: unpinned floating action tags (tag-hijack vector),
// write-all token permissions, and pull_request_target untrusted checkout.
func AuditGitHubWorkflow(filePath string, content []byte) []Finding {
	lines := strings.Split(string(content), "\n")
	var findings []Finding
	hasPRTarget := false
	hasPRHeadCheckout := false

	for idx, raw := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if strings.Contains(trimmed, "pull_request_target") {
			hasPRTarget = true
		}
		if strings.Contains(trimmed, "github.event.pull_request.head.sha") ||
			strings.Contains(trimmed, "github.event.pull_request.head.ref") {
			hasPRHeadCheckout = true
		}

		if ghWriteAllRe.MatchString(raw) {
			findings = append(findings, Finding{
				Tool:        "zds-supplychain",
				FindingType: "cicd",
				Severity:    "high",
				RuleID:      "cicd_write_all_permissions",
				Title:       "GitHub Actions workflow grants write-all GITHUB_TOKEN permissions",
				Description: "Restrict workflow permissions to explicit least-privilege scopes (e.g., contents: read).",
				FilePath:    filePath,
				LineNumber:  lineNum,
				Snippet:     trimmed,
				State:       "open",
			})
		}

		if m := ghUsesRe.FindStringSubmatch(raw); len(m) == 3 {
			action, ref := m[1], m[2]
			if strings.HasPrefix(action, "./") || strings.HasPrefix(action, "docker://") {
				continue
			}
			if !ghFullSHARe.MatchString(ref) {
				sev := "medium"
				if strings.EqualFold(ref, "main") || strings.EqualFold(ref, "master") || strings.EqualFold(ref, "latest") {
					sev = "high"
				}
				findings = append(findings, Finding{
					Tool:        "zds-supplychain",
					FindingType: "cicd",
					Severity:    sev,
					RuleID:      "cicd_unpinned_action_tag",
					Title:       fmt.Sprintf("Unpinned GitHub Action %s@%s", action, ref),
					Description: "Pin third-party GitHub Actions to a full 40-character commit SHA to prevent tag-hijacking supply-chain attacks.",
					FilePath:    filePath,
					LineNumber:  lineNum,
					Snippet:     trimmed,
					State:       "open",
				})
			}
		}
	}

	if hasPRTarget && hasPRHeadCheckout {
		findings = append(findings, Finding{
			Tool:        "zds-supplychain",
			FindingType: "cicd",
			Severity:    "critical",
			RuleID:      "cicd_pwn_request_checkout",
			Title:       "Dangerous pull_request_target checkout of untrusted PR head",
			Description: "Checking out untrusted pull request head code inside a pull_request_target workflow allows fork PRs to steal CI secrets.",
			FilePath:    filePath,
			LineNumber:  1,
			State:       "open",
		})
	}

	return findings
}

// AuditPackageJSON inspects an npm package.json for suspicious lifecycle hooks
// (preinstall/postinstall/prepare) associated with credential-harvesting worms
// such as Shai-Hulud and CanisterSprawl.
func AuditPackageJSON(filePath string, content []byte) []Finding {
	var pkg struct {
		Name    string            `json:"name"`
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal(content, &pkg); err != nil {
		return nil
	}

	riskyHooks := []string{"preinstall", "install", "postinstall", "prepare"}
	var findings []Finding
	for _, hook := range riskyHooks {
		cmd, ok := pkg.Scripts[hook]
		if !ok || strings.TrimSpace(cmd) == "" {
			continue
		}
		if npmLifecycleRe.MatchString(cmd) {
			findings = append(findings, Finding{
				Tool:        "zds-supplychain",
				FindingType: "supply_chain",
				Severity:    "critical",
				RuleID:      "npm_suspicious_lifecycle_hook",
				Title:       fmt.Sprintf("Suspicious npm %s lifecycle hook in %s", hook, pkg.Name),
				Description: "Package lifecycle script executes network download, shell eval, or credential/token access during install.",
				FilePath:    filePath,
				PackageName: pkg.Name,
				Snippet:     cmd,
				State:       "open",
			})
		}
	}
	return findings
}
