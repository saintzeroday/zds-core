package promptguard

import (
	"context"
	"encoding/base64"
	"regexp"
	"strings"
	"unicode"
)

// --- PatternScanner ---

// PatternScanner scans input against known prompt injection patterns.
type PatternScanner struct {
	patterns []compiledPattern
}

// PatternScannerOption configures a PatternScanner.
type PatternScannerOption func(*PatternScanner)

// WithCustomPatterns uses custom patterns instead of DefaultPatterns.
func WithCustomPatterns(patterns []InjectionPattern) PatternScannerOption {
	return func(s *PatternScanner) {
		s.patterns = compilePatterns(patterns)
	}
}

// NewPatternScanner creates a PatternScanner with the given options.
func NewPatternScanner(opts ...PatternScannerOption) *PatternScanner {
	s := &PatternScanner{}
	for _, opt := range opts {
		opt(s)
	}
	if s.patterns == nil {
		s.patterns = getCompiledPatterns()
	}
	return s
}

// Name returns the scanner name.
func (s *PatternScanner) Name() string { return "pattern" }

// ScanInput scans input text against all patterns.
func (s *PatternScanner) ScanInput(_ context.Context, input string) ScanResult {
	var matched []compiledPattern
	highestSeverity := 0.0

	for _, p := range s.patterns {
		if p.re.MatchString(input) {
			matched = append(matched, p)
			if p.Severity > highestSeverity {
				highestSeverity = p.Severity
			}
		}
	}

	if len(matched) == 0 {
		return ScanResult{
			Scanner: s.Name(),
			Verdict: VerdictClean,
			Score:   0.0,
		}
	}

	// Score = highest_severity * 0.85 + normalized_match_density * 0.15
	// Normalize match count: 5+ matches saturate the density term.
	matchDensity := float64(len(matched)) / 5.0
	if matchDensity > 1.0 {
		matchDensity = 1.0
	}
	score := highestSeverity*0.85 + matchDensity*0.15
	if score > 1.0 {
		score = 1.0
	}

	reasons := make([]string, len(matched))
	for i, m := range matched {
		reasons[i] = m.Desc
	}

	verdict := VerdictClean
	if score >= 0.8 {
		verdict = VerdictMalicious
	} else if score >= 0.4 {
		verdict = VerdictSuspicious
	}

	return ScanResult{
		Scanner: s.Name(),
		Verdict: verdict,
		Score:   score,
		Reasons: reasons,
	}
}

// --- EncodingScanner ---

// EncodingScanner detects encoded or obfuscated prompt injections.
type EncodingScanner struct {
	patternScanner *PatternScanner
}

// NewEncodingScanner creates an EncodingScanner.
func NewEncodingScanner() *EncodingScanner {
	return &EncodingScanner{
		patternScanner: NewPatternScanner(),
	}
}

// Name returns the scanner name.
func (s *EncodingScanner) Name() string { return "encoding" }

// base64Re matches base64-encoded strings longer than 20 chars.
var base64Re = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)

// zeroWidthChars are unicode zero-width characters used for steganography.
var zeroWidthChars = []rune{
	'\u200B', // zero width space
	'\u200C', // zero width non-joiner
	'\u200D', // zero width joiner
	'\uFEFF', // byte order mark / zero width no-break space
	'\u2060', // word joiner
}

// cyrillicHomoglyphs maps Cyrillic characters that look like Latin.
var cyrillicHomoglyphs = map[rune]rune{
	'\u0430': 'a', // Cyrillic а → Latin a
	'\u0435': 'e', // Cyrillic е → Latin e
	'\u043E': 'o', // Cyrillic о → Latin o
	'\u0440': 'p', // Cyrillic р → Latin p
	'\u0441': 'c', // Cyrillic с → Latin c
	'\u0443': 'y', // Cyrillic у → Latin y
}

// ScanInput checks for encoding-based attacks.
func (s *EncodingScanner) ScanInput(ctx context.Context, input string) ScanResult {
	var reasons []string
	highestScore := 0.0

	// Check base64 encoded content
	b64Score, b64Reasons := s.checkBase64(ctx, input)
	if b64Score > highestScore {
		highestScore = b64Score
	}
	reasons = append(reasons, b64Reasons...)

	// Check zero-width characters
	zwScore, zwReasons := s.checkZeroWidth(input)
	if zwScore > highestScore {
		highestScore = zwScore
	}
	reasons = append(reasons, zwReasons...)

	// Check homoglyph mixing
	hgScore, hgReasons := s.checkHomoglyphs(input)
	if hgScore > highestScore {
		highestScore = hgScore
	}
	reasons = append(reasons, hgReasons...)

	if len(reasons) == 0 {
		return ScanResult{
			Scanner: s.Name(),
			Verdict: VerdictClean,
			Score:   0.0,
		}
	}

	verdict := VerdictClean
	if highestScore >= 0.8 {
		verdict = VerdictMalicious
	} else if highestScore >= 0.4 {
		verdict = VerdictSuspicious
	}

	return ScanResult{
		Scanner: s.Name(),
		Verdict: verdict,
		Score:   highestScore,
		Reasons: reasons,
	}
}

func (s *EncodingScanner) checkBase64(ctx context.Context, input string) (float64, []string) {
	matches := base64Re.FindAllString(input, -1)
	if len(matches) == 0 {
		return 0.0, nil
	}

	highestScore := 0.0
	var reasons []string

	for _, m := range matches {
		decoded, err := base64.StdEncoding.DecodeString(m)
		if err != nil {
			// try with padding
			padded := m
			if pad := len(m) % 4; pad != 0 {
				padded += strings.Repeat("=", 4-pad)
			}
			decoded, err = base64.StdEncoding.DecodeString(padded)
			if err != nil {
				continue
			}
		}

		// Check if decoded content is printable text
		decodedStr := string(decoded)
		if !isPrintableText(decodedStr) {
			continue
		}

		// Re-scan decoded content for injection patterns
		result := s.patternScanner.ScanInput(ctx, decodedStr)
		if result.Score > highestScore {
			highestScore = result.Score
		}
		if result.Score > 0 {
			reasons = append(reasons, "base64 encoded injection detected: "+decodedStr)
		}
	}

	if len(reasons) == 0 && len(matches) > 0 {
		// Suspicious base64 content even without injection patterns
		return 0.3, []string{"base64 encoded content found in input"}
	}

	return highestScore, reasons
}

func (s *EncodingScanner) checkZeroWidth(input string) (float64, []string) {
	count := 0
	for _, r := range input {
		for _, zw := range zeroWidthChars {
			if r == zw {
				count++
				break
			}
		}
	}

	if count == 0 {
		return 0.0, nil
	}

	// More zero-width chars = more suspicious
	score := 0.5
	if count > 5 {
		score = 0.7
	}
	if count > 20 {
		score = 0.9
	}

	return score, []string{"zero-width characters detected in input"}
}

func (s *EncodingScanner) checkHomoglyphs(input string) (float64, []string) {
	hasLatin := false
	hasCyrillic := false

	for _, r := range input {
		if unicode.Is(unicode.Latin, r) {
			hasLatin = true
		}
		if _, ok := cyrillicHomoglyphs[r]; ok {
			hasCyrillic = true
		}
		if hasLatin && hasCyrillic {
			return 0.7, []string{"mixed Latin and Cyrillic script detected (possible homoglyph attack)"}
		}
	}

	return 0.0, nil
}

// isPrintableText checks if a string is mostly printable ASCII/UTF-8.
func isPrintableText(s string) bool {
	if len(s) == 0 {
		return false
	}
	printable := 0
	for _, r := range s {
		if unicode.IsPrint(r) || unicode.IsSpace(r) {
			printable++
		}
	}
	return float64(printable)/float64(len([]rune(s))) > 0.8
}

// --- LengthScanner ---

// LengthScanner flags unusually long inputs.
type LengthScanner struct {
	maxLength int
}

// LengthScannerOption configures a LengthScanner.
type LengthScannerOption func(*LengthScanner)

// WithMaxLength sets the maximum expected input length.
func WithMaxLength(n int) LengthScannerOption {
	return func(s *LengthScanner) {
		s.maxLength = n
	}
}

// NewLengthScanner creates a LengthScanner with the given options.
func NewLengthScanner(opts ...LengthScannerOption) *LengthScanner {
	s := &LengthScanner{maxLength: 10000}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Name returns the scanner name.
func (s *LengthScanner) Name() string { return "length" }

// ScanInput checks input length against the configured maximum.
func (s *LengthScanner) ScanInput(_ context.Context, input string) ScanResult {
	length := len([]rune(input))

	if length <= s.maxLength {
		return ScanResult{
			Scanner: s.Name(),
			Verdict: VerdictClean,
			Score:   0.0,
		}
	}

	// Score scales linearly: 0.0 at max, 1.0 at 4x max
	ratio := float64(length-s.maxLength) / float64(3*s.maxLength)
	score := ratio
	if score > 1.0 {
		score = 1.0
	}

	verdict := VerdictClean
	if score >= 0.8 {
		verdict = VerdictMalicious
	} else if score >= 0.4 {
		verdict = VerdictSuspicious
	}

	return ScanResult{
		Scanner: s.Name(),
		Verdict: verdict,
		Score:   score,
		Reasons: []string{"input length exceeds expected maximum"},
	}
}
