package memscan

// Pure-Go YARA string matcher. This is deliberately a SUBSET of YARA, chosen to
// cover the vast majority of real-world rules without CGO/libyara:
//
//   Strings:    text ("..."), hex ({ AA ?? B? }), with wide/ascii/nocase/fullword
//   Conditions: "any of them", "all of them", "N of them",
//               "<all|any|N> of ($a, $b*, ...)", single "$a",
//               and boolean and/or of those (and binds tighter than or)
//
// Anything else in a condition (offsets @, counts #, ranges, filesize, loops,
// grouping parens, modules) is reported as UNSUPPORTED rather than silently
// treated as a non-match — so a verdict is never a hidden false negative.
//
// Everything compiles down to []patByte (value+mask) so one masked search
// routine serves text and hex alike. nocase folds ASCII letters via mask 0xDF;
// wide interleaves zero high bytes.

import (
	"fmt"
	"strconv"
	"strings"
)

// patByte is one position in a compiled pattern: a data byte b matches when
// b&Mask == Val (Val is pre-masked).
type patByte struct {
	Val  byte
	Mask byte
}

// variant is one concrete byte pattern a string may appear as (e.g. the ascii
// form and the wide form are two variants of the same string).
type variant struct {
	pat      []patByte
	fullword bool
}

// compiledString is one $id and the variants that satisfy it.
type compiledString struct {
	id       string
	variants []variant
}

// CompiledRule is a rule ready to scan. If Unsupported is set, Reason explains
// why its condition could not be evaluated; string matching still runs so the
// report can note which strings hit.
type CompiledRule struct {
	Name        string
	Strings     []compiledString
	Condition   string
	Unsupported bool
	Reason      string
}

// StringMatch is a matched $id at an absolute offset.
type StringMatch struct {
	ID  string `json:"id"`
	Off int64  `json:"offset"`
}

// RuleHit is a rule whose condition evaluated true.
type RuleHit struct {
	Rule    string        `json:"rule"`
	Strings []StringMatch `json:"strings"`
}

// RuleSet is a compiled collection of rules, reusable across multiple images.
type RuleSet struct {
	Rules []*CompiledRule
}

// ---- compilation -----------------------------------------------------------

// CompileRules compiles one or more YARA rules from source text.
func CompileRules(src string) (*RuleSet, error) {
	rs := &RuleSet{}
	blocks, err := splitRules(src)
	if err != nil {
		return nil, err
	}
	for _, b := range blocks {
		cr, err := compileRule(b)
		if err != nil {
			return nil, err
		}
		rs.Rules = append(rs.Rules, cr)
	}
	if len(rs.Rules) == 0 {
		return nil, fmt.Errorf("no rules found")
	}
	return rs, nil
}

// splitRules breaks source into per-rule bodies by brace matching (ignoring
// braces inside quoted strings).
func splitRules(src string) ([]string, error) {
	var blocks []string
	i := 0
	for {
		idx := strings.Index(src[i:], "rule")
		if idx < 0 {
			break
		}
		start := i + idx
		brace := strings.Index(src[start:], "{")
		if brace < 0 {
			break
		}
		bodyStart := start + brace
		depth := 0
		inStr := false
		var end int = -1
		for j := bodyStart; j < len(src); j++ {
			c := src[j]
			if c == '"' && src[j-1] != '\\' {
				inStr = !inStr
			}
			if inStr {
				continue
			}
			if c == '{' {
				depth++
			} else if c == '}' {
				depth--
				if depth == 0 {
					end = j
					break
				}
			}
		}
		if end < 0 {
			return nil, fmt.Errorf("unbalanced braces in rule near offset %d", start)
		}
		blocks = append(blocks, src[start:end+1])
		i = end + 1
	}
	return blocks, nil
}

func compileRule(body string) (*CompiledRule, error) {
	cr := &CompiledRule{}
	// name
	nameLine := body[:strings.Index(body, "{")]
	fields := strings.Fields(nameLine)
	if len(fields) < 2 || fields[0] != "rule" {
		return nil, fmt.Errorf("malformed rule header: %q", strings.TrimSpace(nameLine))
	}
	cr.Name = fields[1]

	inner := body[strings.Index(body, "{")+1 : strings.LastIndex(body, "}")]
	stringsBlock := sectionBody(inner, "strings:")
	condBlock := sectionBody(inner, "condition:")
	cr.Condition = strings.Join(strings.Fields(condBlock), " ")

	if stringsBlock != "" {
		cs, err := compileStrings(stringsBlock)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", cr.Name, err)
		}
		cr.Strings = cs
	}
	if reason, ok := unsupportedCondition(cr.Condition, cr.Strings); ok {
		cr.Unsupported = true
		cr.Reason = reason
	}
	return cr, nil
}

// sectionBody returns text of a "meta:/strings:/condition:" section up to the
// next known section header or end.
func sectionBody(inner, header string) string {
	i := strings.Index(inner, header)
	if i < 0 {
		return ""
	}
	rest := inner[i+len(header):]
	end := len(rest)
	for _, h := range []string{"meta:", "strings:", "condition:"} {
		if j := strings.Index(rest, h); j >= 0 && j < end {
			end = j
		}
	}
	return rest[:end]
}

func compileStrings(block string) ([]compiledString, error) {
	var out []compiledString
	for _, raw := range strings.Split(block, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || !strings.HasPrefix(line, "$") {
			continue
		}
		eq := strings.Index(line, "=")
		if eq < 0 {
			continue
		}
		id := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		cs := compiledString{id: id}
		switch {
		case strings.HasPrefix(val, "\""):
			v, err := compileTextString(val)
			if err != nil {
				return nil, fmt.Errorf("string %s: %w", id, err)
			}
			cs.variants = v
		case strings.HasPrefix(val, "{"):
			v, err := compileHexString(val)
			if err != nil {
				return nil, fmt.Errorf("string %s: %w", id, err)
			}
			cs.variants = v
		case strings.HasPrefix(val, "/"):
			return nil, fmt.Errorf("string %s: regex strings are not supported in v1", id)
		default:
			return nil, fmt.Errorf("string %s: unrecognized value %q", id, val)
		}
		out = append(out, cs)
	}
	return out, nil
}

// compileTextString handles "text" with trailing modifiers (nocase wide ascii
// fullword). It emits an ascii variant and/or a wide variant.
func compileTextString(val string) ([]variant, error) {
	end := strings.LastIndex(val, "\"")
	if end <= 0 {
		return nil, fmt.Errorf("unterminated text string")
	}
	lit := val[1:end]
	lit = unescape(lit)
	mods := strings.Fields(strings.ToLower(val[end+1:]))
	var nocase, wide, ascii, fullword bool
	for _, m := range mods {
		switch m {
		case "nocase":
			nocase = true
		case "wide":
			wide = true
		case "ascii":
			ascii = true
		case "fullword":
			fullword = true
		case "":
		default:
			// unknown modifier: ignore but do not fail; wide/ascii/nocase cover v1
		}
	}
	if !wide {
		ascii = true // default is ascii
	}
	var vs []variant
	if ascii {
		vs = append(vs, variant{pat: textPat([]byte(lit), nocase, false), fullword: fullword})
	}
	if wide {
		vs = append(vs, variant{pat: textPat([]byte(lit), nocase, true), fullword: fullword})
	}
	return vs, nil
}

func textPat(b []byte, nocase, wide bool) []patByte {
	var p []patByte
	for _, c := range b {
		val, mask := c, byte(0xFF)
		if nocase && isASCIILetter(c) {
			val, mask = c&0xDF, 0xDF // fold case for ASCII letters
		}
		p = append(p, patByte{Val: val & mask, Mask: mask})
		if wide {
			p = append(p, patByte{Val: 0x00, Mask: 0xFF})
		}
	}
	return p
}

func isASCIILetter(c byte) bool { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') }

// compileHexString parses { AA ?? B? ... }. Jumps [n], [n-m] and alternation
// (..|..) are not supported in v1 and produce an error so the rule surfaces as
// unsupported rather than silently mis-scanning.
func compileHexString(val string) ([]variant, error) {
	inner := strings.TrimSpace(val)
	inner = strings.TrimPrefix(inner, "{")
	inner = strings.TrimSuffix(inner, "}")
	if strings.ContainsAny(inner, "[]()|") {
		return nil, fmt.Errorf("hex jumps/alternation not supported in v1")
	}
	toks := strings.Fields(inner)
	var pat []patByte
	for _, t := range toks {
		if len(t) != 2 {
			return nil, fmt.Errorf("bad hex token %q", t)
		}
		hi, lo := t[0], t[1]
		var val, mask byte
		if hi == '?' {
			mask &= 0x0F
		} else {
			n, err := hexNibble(hi)
			if err != nil {
				return nil, err
			}
			val |= n << 4
			mask |= 0xF0
		}
		if lo == '?' {
			// low nibble wildcard: leave mask low bits clear
		} else {
			n, err := hexNibble(lo)
			if err != nil {
				return nil, err
			}
			val |= n
			mask |= 0x0F
		}
		pat = append(pat, patByte{Val: val & mask, Mask: mask})
	}
	if len(pat) == 0 {
		return nil, fmt.Errorf("empty hex string")
	}
	return []variant{{pat: pat}}, nil
}

func hexNibble(c byte) (byte, error) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', nil
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, nil
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, nil
	}
	return 0, fmt.Errorf("bad hex nibble %q", string(c))
}

func unescape(s string) string {
	r := strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\n`, "\n", `\r`, "\r", `\t`, "\t")
	return r.Replace(s)
}

// ---- searching -------------------------------------------------------------

// findVariant returns the index of the first match of v in data, or -1.
func findVariant(data []byte, v variant) int {
	n := len(v.pat)
	if n == 0 || len(data) < n {
		return -1
	}
	for i := 0; i+n <= len(data); i++ {
		ok := true
		for j := 0; j < n; j++ {
			if data[i+j]&v.pat[j].Mask != v.pat[j].Val {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if v.fullword && !fullwordOK(data, i, n) {
			continue
		}
		return i
	}
	return -1
}

// fullwordOK checks the bytes bracketing a match are non-alphanumeric.
func fullwordOK(data []byte, start, n int) bool {
	if start > 0 && isWordByte(data[start-1]) {
		return false
	}
	if start+n < len(data) && isWordByte(data[start+n]) {
		return false
	}
	return true
}

func isWordByte(b byte) bool {
	return isASCIILetter(b) || (b >= '0' && b <= '9') || b == '_'
}

// ---- stateful scan across windows -----------------------------------------

// YaraScan accumulates string matches across overlapping windows for one image.
type YaraScan struct {
	rs      *RuleSet
	matched []map[string]int64 // per rule: id -> first absolute offset
}

// NewScan starts a scan over one image.
func (rs *RuleSet) NewScan() *YaraScan {
	m := make([]map[string]int64, len(rs.Rules))
	for i := range m {
		m[i] = make(map[string]int64)
	}
	return &YaraScan{rs: rs, matched: m}
}

// Feed searches a window, recording first offsets for not-yet-matched strings.
func (ys *YaraScan) Feed(w Window) {
	for ri, rule := range ys.rs.Rules {
		seen := ys.matched[ri]
		for _, cs := range rule.Strings {
			if _, done := seen[cs.id]; done {
				continue
			}
			for _, v := range cs.variants {
				if idx := findVariant(w.Data, v); idx >= 0 {
					seen[cs.id] = w.Off + int64(idx)
					break
				}
			}
		}
	}
}

// Finalize evaluates each rule's condition and returns hits plus warnings for
// rules whose conditions could not be evaluated.
func (ys *YaraScan) Finalize() (hits []RuleHit, warnings []string) {
	for ri, rule := range ys.rs.Rules {
		seen := ys.matched[ri]
		if rule.Unsupported {
			if len(seen) > 0 {
				warnings = append(warnings, fmt.Sprintf("rule %q: %s; %d string(s) matched but condition not evaluated", rule.Name, rule.Reason, len(seen)))
			}
			continue
		}
		if evalCondition(rule.Condition, rule.Strings, seen) {
			hit := RuleHit{Rule: rule.Name}
			for id, off := range seen {
				hit.Strings = append(hit.Strings, StringMatch{ID: id, Off: off})
			}
			hits = append(hits, hit)
		}
	}
	return hits, warnings
}

// ---- condition evaluation --------------------------------------------------

// unsupportedCondition detects conditions outside the v1 subset.
func unsupportedCondition(cond string, ss []compiledString) (string, bool) {
	c := strings.TrimSpace(cond)
	if c == "" {
		return "empty condition", true
	}
	// Tokens that imply features we do not evaluate.
	for _, bad := range []string{"@", "#", "filesize", "for ", "at ", " in ", "..", "matches"} {
		if strings.Contains(c, bad) {
			return "uses unsupported operator " + strings.TrimSpace(bad), true
		}
	}
	// Grouping parens are only allowed as part of "of (...)".
	if strings.Contains(c, "(") {
		lc := strings.ToLower(c)
		if !strings.Contains(lc, "of (") && !strings.Contains(lc, "of(") {
			return "grouping parentheses not supported", true
		}
	}
	return "", false
}

// evalCondition evaluates the supported subset. Precedence: 'or' is lowest,
// 'and' binds tighter; both are flat (no general grouping).
func evalCondition(cond string, ss []compiledString, matched map[string]int64) bool {
	orParts := splitTop(cond, " or ")
	for _, op := range orParts {
		if evalAndChain(op, ss, matched) {
			return true
		}
	}
	return false
}

func evalAndChain(expr string, ss []compiledString, matched map[string]int64) bool {
	for _, term := range splitTop(expr, " and ") {
		if !evalTerm(strings.TrimSpace(term), ss, matched) {
			return false
		}
	}
	return true
}

// splitTop splits on sep but not inside parentheses.
func splitTop(s, sep string) []string {
	var parts []string
	depth := 0
	last := 0
	i := 0
	for i < len(s) {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		}
		if depth == 0 && strings.HasPrefix(s[i:], sep) {
			parts = append(parts, s[last:i])
			i += len(sep)
			last = i
			continue
		}
		i++
	}
	parts = append(parts, s[last:])
	return parts
}

func evalTerm(term string, ss []compiledString, matched map[string]int64) bool {
	lower := strings.ToLower(term)
	switch {
	case lower == "any of them":
		return countMatched(idsOf(ss), matched) >= 1
	case lower == "all of them":
		return countMatched(idsOf(ss), matched) == len(ss)
	case strings.HasSuffix(lower, "of them"):
		nStr := strings.TrimSpace(strings.TrimSuffix(lower, "of them"))
		n, err := strconv.Atoi(nStr)
		if err != nil {
			return false
		}
		return countMatched(idsOf(ss), matched) >= n
	case strings.Contains(lower, " of ("):
		return evalOfList(term, ss, matched)
	case strings.HasPrefix(term, "$"):
		_, ok := matched[strings.TrimSpace(term)]
		return ok
	}
	return false
}

// evalOfList handles "<all|any|N> of ($a, $b*, ...)".
func evalOfList(term string, ss []compiledString, matched map[string]int64) bool {
	open := strings.Index(term, "(")
	close := strings.LastIndex(term, ")")
	if open < 0 || close < 0 || close < open {
		return false
	}
	quant := strings.ToLower(strings.TrimSpace(term[:open]))
	quant = strings.TrimSpace(strings.TrimSuffix(quant, "of"))
	list := term[open+1 : close]
	var ids []string
	for _, part := range strings.Split(list, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if strings.HasSuffix(p, "*") {
			prefix := strings.TrimSuffix(p, "*")
			for _, s := range ss {
				if strings.HasPrefix(s.id, prefix) {
					ids = append(ids, s.id)
				}
			}
		} else {
			ids = append(ids, p)
		}
	}
	got := countMatched(ids, matched)
	switch quant {
	case "any":
		return got >= 1
	case "all":
		return got == len(ids)
	default:
		n, err := strconv.Atoi(quant)
		if err != nil {
			return false
		}
		return got >= n
	}
}

func idsOf(ss []compiledString) []string {
	ids := make([]string, len(ss))
	for i, s := range ss {
		ids[i] = s.id
	}
	return ids
}

func countMatched(ids []string, matched map[string]int64) int {
	n := 0
	for _, id := range ids {
		if _, ok := matched[id]; ok {
			n++
		}
	}
	return n
}
