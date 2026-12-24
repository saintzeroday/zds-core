# PromptGuard

Reusable Go library for LLM prompt injection defense. Zero external dependencies.

## Commands
```bash
go build ./...          # Build
go test ./... -count=1  # Test
go test ./... -race     # Test with race detector
go vet ./...            # Static analysis
```

## Architecture
Scanner pipeline pattern — composable InputScanners and OutputScanners chained via Pipeline.

4 defense layers:
1. **Input scanners** (input.go, patterns.go) — pattern matching, encoding detection, length checks
2. **Privilege separation** (privilege.go) — dual-LLM quarantine/execute boundary
3. **Output scanners** (output.go, canary.go) — leak detection, format enforcement, canary tokens
4. **Behavioral monitoring** (monitor.go) — budget, alignment, timing monitors

## Conventions
- Go stdlib only — no external deps in core library
- Table-driven tests with t.Run, t.Helper(), t.Errorf("got %v, want %v")
- Error strings: lowercase, no punctuation
- Interfaces for extension: InputScanner, OutputScanner
- Functional options pattern for configuration (WithInputScanner, WithThreshold, etc.)
