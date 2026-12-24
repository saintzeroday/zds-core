# PromptGuard

Go library for defending AI agents against prompt injection. Implements all 4 defense patterns from [OWASP LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/).

Zero external dependencies. Composable scanners. Drop-in for any Go project.

## Install

```bash
go get github.com/saintzeroday/zds-core/internal/promptguard
```

## Architecture

```
Input → [InputScanners] → LLM → [OutputScanners] → [Monitor] → Response
         Pattern Match      ↑        Leak Detection    Budget
         Encoding Detect    |        Format Enforce     Alignment
         Length Check        |        Canary Tokens      Timing
                           |
                    [Privilege Separation]
                    Quarantine → Structured Intent → Privileged Execution
```

## Quick Start

```go
package main

import (
    "context"
    "fmt"

    pg "github.com/saintzeroday/zds-core/internal/promptguard"
)

func main() {
    pipeline := pg.NewPipeline(
        pg.WithInputScanner(pg.NewPatternScanner()),
        pg.WithInputScanner(pg.NewEncodingScanner()),
        pg.WithInputScanner(pg.NewLengthScanner(0)),
        pg.WithThreshold(0.7),
    )

    result := pipeline.ScanInput(context.Background(), userInput)
    if result.Blocked {
        // reject the input
    }
}
```

## 4 Defense Layers

### Layer 1: Input Scanners

| Scanner | Detects |
|---------|---------|
| `PatternScanner` | 58 known injection patterns — direct injection, template markers, role hijacking, jailbreaks, exfiltration |
| `EncodingScanner` | Base64 obfuscation, zero-width Unicode, Cyrillic-Latin homoglyphs |
| `LengthScanner` | Anomalously long inputs |

```go
// Custom patterns
scanner := pg.NewPatternScanner([]pg.InjectionPattern{
    {Pattern: `(?i)my custom pattern`, Severity: 0.9, Category: pg.CategoryDirectInjection, Desc: "custom rule"},
})
```

### Layer 2: Privilege Separation

Dual-LLM architecture inspired by [Google DeepMind's CaMeL](https://arxiv.org/abs/2503.18813). Quarantined LLM extracts structured intent; privileged LLM executes with tools.

```go
boundary := pg.NewPrivilegeBoundary(
    quarantineFunc,  // unprivileged LLM — extracts intent, no tools
    executeFunc,     // privileged LLM — has tools, only sees Intent
    pg.WithAllowedActions([]string{"search", "summarize", "translate"}),
    pg.WithBoundaryPipeline(pipeline),
)

result, err := boundary.Process(ctx, untrustedInput)
```

### Layer 3: Output Scanners

| Scanner | Detects |
|---------|---------|
| `LeakScanner` | System prompt leakage, meta-phrases ("my instructions are...") |
| `FormatScanner` | Output format violations (JSON, enum enforcement) |
| `BoundsScanner` | Out-of-range numeric values in JSON output |
| `CanaryScanner` | Canary token leakage (embed unique tokens, detect if they appear in output) |

```go
canary := pg.NewCanary()
prompt := canary.Embed(systemPrompt)
// ... send to LLM ...
if canary.Leaked(output) {
    // data exfiltration detected
}
```

### Layer 4: Behavioral Monitoring

```go
monitor := pg.NewMonitor(
    pg.NewBudgetMonitor(10, map[string]int{"delete": 1, "send_email": 3}),
    pg.NewAlignmentMonitor(map[string][]string{
        "search":    {"web_search", "db_query"},
        "summarize": {"read_file"},
    }),
    pg.NewTimingMonitor(30*time.Second, 20),
)

// Before each tool call
if err := monitor.CheckToolCall(intent, "web_search"); err != nil {
    // budget exceeded or misaligned action
}
```

## HTTP Middleware

See [example/middleware](example/middleware/main.go) for a complete HTTP middleware that scans POST bodies before forwarding to your LLM endpoint.

## Verdicts

| Verdict | Score Range | Meaning |
|---------|-------------|---------|
| `Clean` | 0.0 - 0.39 | No injection detected |
| `Suspicious` | 0.4 - 0.69 | Possible injection, flag for review |
| `Malicious` | 0.7 - 1.0 | Definite injection, block |

## License

MIT — Zero Day Security LLC
