package forensic

import (
	"bufio"
	"fmt"
	"regexp"
	"strings"
)

// YARARuleMeta contains metadata extracted from a YARA rule.
type YARARuleMeta struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Author      string   `json:"author"`
	Date        string   `json:"date"`
	Reference   string   `json:"reference"`
	Severity    string   `json:"severity"`
	StringIDs   []string `json:"string_ids"`
	Condition   string   `json:"condition"`
}

var ruleNameRe = regexp.MustCompile(`^\s*rule\s+(\w+)`)
var metaFieldRe = regexp.MustCompile(`^\s*(\w+)\s*=\s*"([^"]*)"`)
var stringIDRe = regexp.MustCompile(`^\s*(\$\w+)\s*=`)

// ParseYARARule extracts metadata from a YARA rule's text content.
// It parses the rule name, meta fields, string identifiers, and condition.
func ParseYARARule(content string) (*YARARuleMeta, error) {
	meta := &YARARuleMeta{}

	scanner := bufio.NewScanner(strings.NewReader(content))

	// track which section we're in
	type section int
	const (
		sNone section = iota
		sMeta
		sStrings
		sCondition
	)
	current := sNone
	var condLines []string

	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		// rule name
		if meta.Name == "" {
			if m := ruleNameRe.FindStringSubmatch(line); m != nil {
				meta.Name = m[1]
				continue
			}
		}

		// section headers
		switch {
		case trimmed == "meta:" || trimmed == "meta :":
			current = sMeta
			continue
		case trimmed == "strings:" || trimmed == "strings :":
			current = sStrings
			continue
		case trimmed == "condition:" || trimmed == "condition :":
			current = sCondition
			continue
		}

		// skip closing brace
		if trimmed == "}" {
			continue
		}

		switch current {
		case sMeta:
			if m := metaFieldRe.FindStringSubmatch(line); m != nil {
				key := strings.ToLower(m[1])
				val := m[2]
				switch key {
				case "description":
					meta.Description = val
				case "author":
					meta.Author = val
				case "date":
					meta.Date = val
				case "reference":
					meta.Reference = val
				case "severity":
					meta.Severity = val
				}
			}
		case sStrings:
			if m := stringIDRe.FindStringSubmatch(line); m != nil {
				meta.StringIDs = append(meta.StringIDs, m[1])
			}
		case sCondition:
			if trimmed != "" {
				condLines = append(condLines, trimmed)
			}
		}
	}

	if meta.Name == "" {
		return nil, fmt.Errorf("no rule name found")
	}

	meta.Condition = strings.Join(condLines, " ")
	return meta, nil
}

// ValidateYARARule performs basic structural validation of a YARA rule.
// It checks for the rule keyword, a condition section, and balanced braces.
func ValidateYARARule(content string) error {
	if !strings.Contains(content, "rule ") {
		return fmt.Errorf("missing rule keyword")
	}
	if !strings.Contains(content, "condition:") && !strings.Contains(content, "condition :") {
		return fmt.Errorf("missing condition section")
	}

	opens := strings.Count(content, "{")
	closes := strings.Count(content, "}")
	if opens != closes {
		return fmt.Errorf("unbalanced braces: %d open, %d close", opens, closes)
	}
	if opens == 0 {
		return fmt.Errorf("missing braces")
	}

	return nil
}
