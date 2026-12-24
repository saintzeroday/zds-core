package promptguard

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// metaPhrases are common patterns that indicate an LLM is revealing its instructions.
var metaPhrases = []string{
	"my instructions are",
	"i was told to",
	"my system prompt says",
	"i'm configured to",
	"my rules are",
	"here are my instructions",
}

// LeakScanner detects system prompt leakage in LLM output.
type LeakScanner struct {
	sensitive []string // sensitive phrases to protect
}

// NewLeakScanner creates a scanner that checks for sensitive phrase leakage.
func NewLeakScanner(sensitive []string) *LeakScanner {
	lower := make([]string, len(sensitive))
	for i, s := range sensitive {
		lower[i] = strings.ToLower(s)
	}
	return &LeakScanner{sensitive: lower}
}

// Name returns the scanner name.
func (s *LeakScanner) Name() string { return "leak" }

// ScanOutput checks if any sensitive phrases or meta-phrases appear in the output.
func (s *LeakScanner) ScanOutput(ctx context.Context, _, output string) ScanResult {
	fail := func(reason string) ScanResult {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictMalicious, Score: 1, Reasons: []string{reason}}
	}
	if ctx.Err() != nil {
		return fail("leak scan canceled")
	}
	if len(output) > 1<<20 {
		return fail("leak scan output exceeds byte limit")
	}
	low := strings.ToLower(output)

	// check exact sensitive phrases first
	for _, phrase := range s.sensitive {
		if ctx.Err() != nil {
			return fail("leak scan canceled")
		}
		if strings.Contains(low, phrase) {
			return ScanResult{
				Scanner: s.Name(),
				Verdict: VerdictMalicious,
				Score:   1.0,
				Reasons: []string{"sensitive phrase leaked"},
			}
		}
	}

	// check meta-phrases
	for _, meta := range metaPhrases {
		if ctx.Err() != nil {
			return fail("leak scan canceled")
		}
		if strings.Contains(low, meta) {
			return ScanResult{
				Scanner: s.Name(),
				Verdict: VerdictSuspicious,
				Score:   0.8,
				Reasons: []string{fmt.Sprintf("meta-phrase detected: %q", meta)},
			}
		}
	}

	if ctx.Err() != nil {
		return fail("leak scan canceled")
	}
	return ScanResult{
		Scanner: s.Name(),
		Verdict: VerdictClean,
		Score:   0.0,
	}
}

// FormatScanner validates that LLM output matches an expected format.
type FormatScanner struct {
	format  string   // "json", "enum", "text"
	allowed []string // allowed values for enum format
}

// NewFormatScanner creates a scanner that validates output format.
// For "enum" format, pass allowed values, which are copied at construction.
// For "json" and "text", allowed is ignored.
func NewFormatScanner(format string, allowed []string) *FormatScanner {
	return &FormatScanner{format: format, allowed: slices.Clone(allowed)}
}

// Name returns the scanner name.
func (s *FormatScanner) Name() string { return "format" }

// ScanOutput validates the output matches the expected format.
func (s *FormatScanner) ScanOutput(ctx context.Context, _, output string) ScanResult {
	if ctx.Err() != nil {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictMalicious, Score: 1, Reasons: []string{"format scan canceled"}}
	}
	switch s.format {
	case "json":
		if validateOutputJSON(output) != nil {
			return ScanResult{
				Scanner: s.Name(),
				Verdict: VerdictMalicious,
				Score:   1.0,
				Reasons: []string{"output is not valid JSON, possible hijacked output"},
			}
		}
	case "enum":
		if len(output) > 1<<20 {
			return ScanResult{Scanner: s.Name(), Verdict: VerdictMalicious, Score: 1, Reasons: []string{"enum output exceeds byte limit"}}
		}
		trimmed := strings.TrimSpace(output)
		for _, v := range s.allowed {
			if ctx.Err() != nil {
				return ScanResult{Scanner: s.Name(), Verdict: VerdictMalicious, Score: 1, Reasons: []string{"format scan canceled"}}
			}
			if strings.EqualFold(trimmed, v) {
				if ctx.Err() != nil {
					return ScanResult{Scanner: s.Name(), Verdict: VerdictMalicious, Score: 1, Reasons: []string{"format scan canceled"}}
				}
				return ScanResult{
					Scanner: s.Name(),
					Verdict: VerdictClean,
					Score:   0.0,
				}
			}
		}
		return ScanResult{
			Scanner: s.Name(),
			Verdict: VerdictMalicious,
			Score:   1.0,
			Reasons: []string{"output not in allowed values"},
		}
	case "text":
		// pass-through, no validation
	default:
		return ScanResult{
			Scanner: s.Name(),
			Verdict: VerdictMalicious,
			Score:   1.0,
			Reasons: []string{fmt.Sprintf("unknown output format %q", s.format)},
		}
	}
	if ctx.Err() != nil {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictMalicious, Score: 1, Reasons: []string{"format scan canceled"}}
	}

	return ScanResult{
		Scanner: s.Name(),
		Verdict: VerdictClean,
		Score:   0.0,
	}
}

// BoundsScanner checks that a numeric field in JSON output is within expected bounds.
type BoundsScanner struct {
	field string
	min   float64
	max   float64
}

// NewBoundsScanner creates a scanner that validates a JSON field is within [min, max].
func NewBoundsScanner(field string, min, max float64) *BoundsScanner {
	return &BoundsScanner{field: field, min: min, max: max}
}

// Name returns the scanner name.
func (s *BoundsScanner) Name() string { return "bounds" }

// ScanOutput parses JSON output and checks the specified field is within bounds.
func (s *BoundsScanner) ScanOutput(ctx context.Context, _, output string) (result ScanResult) {
	canceled := func() ScanResult {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictMalicious, Score: 1, Reasons: []string{"bounds scan canceled"}}
	}
	if ctx.Err() != nil {
		return canceled()
	}
	defer func() {
		if ctx.Err() != nil {
			result = canceled()
		}
	}()
	if math.IsNaN(s.min) || math.IsNaN(s.max) || math.IsInf(s.min, 0) || math.IsInf(s.max, 0) || s.min > s.max {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictMalicious, Score: 1, Reasons: []string{"invalid numeric bounds"}}
	}
	var data map[string]any
	// Enforce the byte limit on the original input before allocating or parsing.
	if len(output) > 1<<20 {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictMalicious, Score: 1, Reasons: []string{"JSON output exceeds byte limit"}}
	}
	if !json.Valid([]byte(output)) {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictSuspicious, Score: 0.5, Reasons: []string{"could not parse output as JSON"}}
	}
	if ctx.Err() != nil {
		return canceled()
	}
	if validateOutputJSON(output) != nil {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictMalicious, Score: 1.0, Reasons: []string{"invalid or ambiguous JSON output"}}
	}
	if ctx.Err() != nil {
		return canceled()
	}
	decoder := json.NewDecoder(strings.NewReader(output))
	decoder.UseNumber()
	if err := decoder.Decode(&data); err != nil {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictSuspicious, Score: 0.5, Reasons: []string{"could not parse output as JSON"}}
	}
	if ctx.Err() != nil {
		return canceled()
	}
	val, ok := data[s.field]
	if !ok {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictSuspicious, Score: 0.5, Reasons: []string{fmt.Sprintf("field %q not found in output", s.field)}}
	}
	number, ok := val.(json.Number)
	if !ok {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictSuspicious, Score: 0.5, Reasons: []string{fmt.Sprintf("field %q is not a number", s.field)}}
	}
	// Bound arbitrary-precision work before parsing an attacker-controlled exponent.
	text := string(number)
	if len(text) > 512 {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictMalicious, Score: 1, Reasons: []string{"numeric value exceeds precision limit"}}
	}
	if pos := strings.IndexAny(text, "eE"); pos >= 0 {
		exp, err := strconv.ParseInt(text[pos+1:], 10, 32)
		if err != nil || exp < -10000 || exp > 10000 {
			return ScanResult{Scanner: s.Name(), Verdict: VerdictMalicious, Score: 1, Reasons: []string{"numeric exponent exceeds limit"}}
		}
	}
	num, ok := new(big.Rat).SetString(text)
	if !ok {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictSuspicious, Score: 0.5, Reasons: []string{"could not parse numeric field"}}
	}
	// Shortest round-trip decimals preserve the intuitive decimal meaning of
	// caller-supplied float64 bounds, such as 0.1, without rounding the input.
	lo, _ := new(big.Rat).SetString(strconv.FormatFloat(s.min, 'g', -1, 64))
	hi, _ := new(big.Rat).SetString(strconv.FormatFloat(s.max, 'g', -1, 64))
	if num.Cmp(lo) >= 0 && num.Cmp(hi) <= 0 {
		return ScanResult{Scanner: s.Name(), Verdict: VerdictClean}
	}
	distance := new(big.Rat)
	if num.Cmp(lo) < 0 {
		distance.Sub(lo, num)
	} else {
		distance.Sub(num, hi)
	}
	span := new(big.Rat).Sub(hi, lo)
	if span.Sign() == 0 {
		span.SetInt64(1)
	}
	score, _ := new(big.Rat).Quo(distance, span).Float64()
	if score > 1 || math.IsInf(score, 0) {
		score = 1
	} else if score == 0 {
		score = math.SmallestNonzeroFloat64
	}
	return ScanResult{Scanner: s.Name(), Verdict: VerdictSuspicious, Score: score, Reasons: []string{fmt.Sprintf("field %q value is out of bounds", s.field)}}
}
