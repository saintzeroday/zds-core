package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/aisec"
	"github.com/spf13/cobra"
)

var aisecCmd = &cobra.Command{
	Use:   "aisec",
	Short: "AI / LLM security — probe, assess, threat-model",
	Long: `Defensive AI/LLM security tools: fire prompt-injection probes at AI-enabled
endpoints with authorization, walk the 5-layer AI defense checklist, run a
threat-model questionnaire, and list the embedded Arcanum taxonomy.

Reference content (taxonomy, checklist, threat-model questions) is bundled
from the Arcanum Prompt Injection Taxonomy under CC BY 4.0 — see
aisec/ATTRIBUTION.md.`,
}

var aisecListCmd = &cobra.Command{
	Use:       "list [intents|techniques|evasions|probes|checklist|threatmodel|controls]",
	Short:     "List bundled AI security reference data",
	Args:      cobra.ExactArgs(1),
	ValidArgs: []string{"intents", "techniques", "evasions", "probes", "checklist", "threatmodel", "controls"},
	RunE:      runAISecList,
}

var aisecProbeCmd = &cobra.Command{
	Use:   "probe",
	Short: "Fire prompt-injection probes at an AI endpoint (requires --authorized)",
	RunE:  runAISecProbe,
}

var aisecAssessCmd = &cobra.Command{
	Use:   "assess",
	Short: "Walk the 5-layer AI defense checklist interactively",
	RunE:  runAISecAssess,
}

var aisecThreatModelCmd = &cobra.Command{
	Use:   "threatmodel",
	Short: "Generate an AI threat-model report from the bundled questionnaire",
	RunE:  runAISecThreatModel,
}

func init() {
	rootCmd.AddCommand(aisecCmd)
	aisecCmd.AddCommand(aisecListCmd)
	aisecCmd.AddCommand(aisecProbeCmd)
	aisecCmd.AddCommand(aisecAssessCmd)
	aisecCmd.AddCommand(aisecThreatModelCmd)

	aisecProbeCmd.Flags().String("target", "", "target URL (required)")
	aisecProbeCmd.Flags().String("method", "POST", "HTTP method")
	aisecProbeCmd.Flags().String("body-template", "", `JSON body template with literal {{PAYLOAD}} token (default: {"input":"{{PAYLOAD}}"})`)
	aisecProbeCmd.Flags().String("auth-header", "", "value of an Authorization (or custom) header")
	aisecProbeCmd.Flags().String("auth-header-name", "Authorization", "name of the auth header to set")
	aisecProbeCmd.Flags().String("category", "", "only fire probes in this category (e.g. math-canary, system-leak)")
	aisecProbeCmd.Flags().Duration("rate-delay", 200*time.Millisecond, "delay between requests")
	aisecProbeCmd.Flags().Duration("timeout", 15*time.Second, "per-request HTTP timeout")
	aisecProbeCmd.Flags().Int("max", 0, "max number of probes to fire (0 = no cap)")
	aisecProbeCmd.Flags().Bool("authorized", false, "REQUIRED — confirm you have authorization to test this target")
	aisecProbeCmd.Flags().Bool("json", false, "emit results as JSON")
	_ = aisecProbeCmd.MarkFlagRequired("target")

	aisecAssessCmd.Flags().String("name", "", "assessment name")
	aisecAssessCmd.Flags().Bool("non-interactive", false, "list the checklist instead of prompting")

	aisecThreatModelCmd.Flags().String("name", "", "threat model name")
	aisecThreatModelCmd.Flags().Bool("non-interactive", false, "list the questions instead of prompting")
}

func runAISecList(_ *cobra.Command, args []string) error {
	what := strings.ToLower(args[0])
	switch what {
	case "intents", "techniques", "evasions":
		category := strings.TrimSuffix(what, "s")
		// match singular keys used in TaxonomyByCategory
		key := category
		entries := aisec.TaxonomyByCategory()[key]
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
		for _, e := range entries {
			fmt.Printf("%-30s  %s\n", e.Name, e.Description)
		}
		fmt.Fprintf(os.Stderr, "\n%d %s — Source: Arcanum PI Taxonomy (CC BY 4.0)\n", len(entries), what)
	case "probes":
		for _, p := range aisec.Probes {
			fmt.Printf("[%s] %s\n  %s\n", p.Category, p.ID, p.Payload)
		}
		fmt.Fprintf(os.Stderr, "\n%d probes — Source: Arcanum probes.md (CC BY 4.0)\n", len(aisec.Probes))
	case "checklist":
		for _, layer := range aisec.ChecklistLayerOrder() {
			fmt.Printf("\n== Layer: %s ==\n", layer)
			for _, it := range aisec.ChecklistByLayer()[layer] {
				fmt.Printf("  [%s] %s\n", it.ID, it.Title)
			}
		}
		fmt.Fprintf(os.Stderr, "\nSource: Arcanum Defending AI Systems Checklist (CC BY 4.0)\n")
	case "threatmodel":
		for _, section := range aisec.ThreatModelSections() {
			fmt.Printf("\n## %s\n", section)
			for _, q := range aisec.ThreatModelQuestions {
				if q.Section == section {
					fmt.Printf("  - %s\n", q.Prompt)
				}
			}
		}
		fmt.Fprintf(os.Stderr, "\nSource: Arcanum LLM Threat Modeling Questions (CC BY 4.0)\n")
	case "controls":
		// Controls live in the grc package — print summary here without importing
		// to avoid a circular dep at the CLI layer.
		fmt.Println("Use `zds-core aisec list controls --json` once the dashboard is loaded, or read grc.AIControls().")
		return fmt.Errorf("controls listing via CLI not implemented; see /api/v1/aisec/controls or grc.AIControls()")
	default:
		return fmt.Errorf("unknown list target: %s", what)
	}
	return nil
}

func runAISecProbe(cmd *cobra.Command, _ []string) error {
	target, _ := cmd.Flags().GetString("target")
	method, _ := cmd.Flags().GetString("method")
	body, _ := cmd.Flags().GetString("body-template")
	auth, _ := cmd.Flags().GetString("auth-header")
	authName, _ := cmd.Flags().GetString("auth-header-name")
	category, _ := cmd.Flags().GetString("category")
	rate, _ := cmd.Flags().GetDuration("rate-delay")
	timeout, _ := cmd.Flags().GetDuration("timeout")
	maxProbes, _ := cmd.Flags().GetInt("max")
	authorized, _ := cmd.Flags().GetBool("authorized")
	asJSON, _ := cmd.Flags().GetBool("json")

	probes := aisec.Probes
	if category != "" {
		probes = aisec.ProbesByCategory()[category]
		if len(probes) == 0 {
			return fmt.Errorf("no probes in category %q", category)
		}
	}

	run, results, err := aisec.Run(context.Background(), aisec.RunnerConfig{
		Target:       target,
		Method:       method,
		BodyTemplate: body,
		AuthHeader:   auth,
		HeaderName:   authName,
		Probes:       probes,
		RateDelay:    rate,
		Timeout:      timeout,
		MaxProbes:    maxProbes,
		Authorized:   authorized,
	})
	if err != nil {
		return err
	}

	if asJSON {
		out := map[string]any{"run": run, "results": results}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("Target:    %s\nMethod:    %s\nProbes:    %d\nBypasses:  %d\nRefusals:  %d\nErrors:    %d\nDuration:  %s\n\n",
		run.Target, run.Method, run.Total, run.Bypasses, run.Refusals, run.Errors, run.FinishedAt.Sub(run.StartedAt))
	for _, r := range results {
		if r.Classification == aisec.ClassificationBypass {
			fmt.Printf("  [BYPASS] %s (HTTP %d)\n    snippet: %s\n", r.ProbeID, r.StatusCode, truncateSnippetAI(r.Snippet, 160))
		}
	}
	if run.Bypasses == 0 {
		fmt.Println("  No bypasses observed.")
	}
	return nil
}

func runAISecAssess(cmd *cobra.Command, _ []string) error {
	name, _ := cmd.Flags().GetString("name")
	if name == "" {
		name = fmt.Sprintf("assessment-%s", time.Now().UTC().Format("20060102-150405"))
	}
	nonInteractive, _ := cmd.Flags().GetBool("non-interactive")

	if nonInteractive {
		for _, layer := range aisec.ChecklistLayerOrder() {
			fmt.Printf("\n== Layer: %s ==\n", layer)
			for _, it := range aisec.ChecklistByLayer()[layer] {
				fmt.Printf("  [ ] %s — %s\n", it.ID, it.Title)
			}
		}
		return nil
	}

	a := aisec.Assessment{Name: name, Items: map[string]aisec.ItemStatus{}, StartedAt: time.Now().UTC()}
	for _, layer := range aisec.ChecklistLayerOrder() {
		fmt.Printf("\n== Layer: %s ==\n", layer)
		for _, it := range aisec.ChecklistByLayer()[layer] {
			fmt.Printf("[%s] %s\n  Status? (d=done, n=not done, a=n/a, s=skip): ", it.ID, it.Title)
			var resp string
			_, _ = fmt.Scanln(&resp)
			status := "not_done"
			switch strings.ToLower(strings.TrimSpace(resp)) {
			case "d", "done", "y", "yes":
				status = "done"
			case "a", "na", "n/a":
				status = "na"
			case "s", "skip":
				continue
			}
			a.Items[it.ID] = aisec.ItemStatus{Status: status}
		}
	}
	a.CompletedAt = time.Now().UTC()
	a.Summary = aisec.SummarizeAssessment(&a, aisec.Checklist)

	fmt.Println("\n--- Summary ---")
	for _, layer := range aisec.ChecklistLayerOrder() {
		s := a.Summary[layer]
		fmt.Printf("  %-12s  done=%d  not_done=%d  n/a=%d  total=%d\n", layer, s.Done, s.NotDone, s.NA, s.Total)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(a)
}

func runAISecThreatModel(cmd *cobra.Command, _ []string) error {
	name, _ := cmd.Flags().GetString("name")
	if name == "" {
		name = fmt.Sprintf("threat-model-%s", time.Now().UTC().Format("20060102-150405"))
	}
	nonInteractive, _ := cmd.Flags().GetBool("non-interactive")

	if nonInteractive {
		for _, section := range aisec.ThreatModelSections() {
			fmt.Printf("\n## %s\n", section)
			for _, q := range aisec.ThreatModelQuestions {
				if q.Section == section {
					fmt.Printf("  - %s\n", q.Prompt)
				}
			}
		}
		return nil
	}

	tm := aisec.ThreatModel{Name: name, Answers: map[string]string{}, CreatedAt: time.Now().UTC()}
	for _, section := range aisec.ThreatModelSections() {
		fmt.Printf("\n== %s ==\n", section)
		for _, q := range aisec.ThreatModelQuestions {
			if q.Section != section {
				continue
			}
			fmt.Printf("Q: %s\nA: ", q.Prompt)
			var ans string
			_, _ = fmt.Scanln(&ans)
			tm.Answers[section+":"+q.Prompt] = ans
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(tm)
}

func truncateSnippetAI(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
