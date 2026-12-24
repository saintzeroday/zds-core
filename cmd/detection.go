package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/detection"
	"github.com/spf13/cobra"
)

var detectionCmd = &cobra.Command{
	Use:   "detection",
	Short: "Detection rule engine — list rules and evaluate events",
}

var detectionRulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "List the built-in detection rules",
	Run: func(cmd *cobra.Command, args []string) {
		rules := detection.BuiltinRules()
		fmt.Printf("%-40s %-10s %s\n", "RULE", "SEVERITY", "MITRE")
		for _, r := range rules {
			fmt.Printf("%-40s %-10s %v\n", r.Name, r.Severity, r.MitreIDs)
		}
		fmt.Printf("\n%d built-in rules\n", len(rules))
	},
}

var detectionEvalCmd = &cobra.Command{
	Use:   "eval",
	Short: "Evaluate a JSON event against the built-in rules and print any alerts",
	RunE: func(cmd *cobra.Command, args []string) error {
		eventJSON, _ := cmd.Flags().GetString("event")
		file, _ := cmd.Flags().GetString("file")
		if file != "" {
			b, err := os.ReadFile(file)
			if err != nil {
				return fmt.Errorf("reading %s: %w", file, err)
			}
			eventJSON = string(b)
		}
		if eventJSON == "" {
			return fmt.Errorf("provide --event '<json>' or --file <path>")
		}

		var event map[string]any
		if err := json.Unmarshal([]byte(eventJSON), &event); err != nil {
			return fmt.Errorf("parsing event json: %w", err)
		}

		rules := detection.BuiltinRules()
		engine := detection.NewEngine()
		for _, r := range rules {
			_ = engine.AddRule(r)
		}

		// Rules only fire when the event's "event_type" matches a rule's data
		// source, so a missing/unknown type silently matches nothing. Warn the
		// analyst rather than letting that look like "no threats found".
		dataSources := map[string]bool{}
		for _, r := range rules {
			dataSources[r.DataSource] = true
		}
		evType, _ := event["event_type"].(string)
		if evType == "" {
			fmt.Fprintln(os.Stderr, "warning: event has no \"event_type\" — no rule can match. Set it to one of the known sources.")
		} else if !dataSources[evType] {
			fmt.Fprintf(os.Stderr, "warning: event_type %q matches no rule's data source — no rule can match.\n", evType)
		}

		alerts := engine.Evaluate(event)

		if len(alerts) == 0 {
			fmt.Println("no rules matched")
			return nil
		}
		fmt.Printf("%d alert(s):\n", len(alerts))
		for _, a := range alerts {
			fmt.Printf("  [%s] %s — %s (matched: %v)\n", a.Severity, a.RuleName, a.Title, a.MatchedFields)
		}
		return nil
	},
}

func init() {
	detectionEvalCmd.Flags().String("event", "", "event as a JSON object")
	detectionEvalCmd.Flags().String("file", "", "path to a JSON event file")
	detectionCmd.AddCommand(detectionRulesCmd, detectionEvalCmd)
	rootCmd.AddCommand(detectionCmd)
}
