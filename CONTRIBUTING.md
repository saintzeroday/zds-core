# Contributing to ZDS Core

Contributions that improve detection quality, reduce false positives, harden boundaries, simplify architecture, or improve operator UX are welcome.

## Development Setup

Requirements:
- Go 1.26+ (`CGO_ENABLED=0` static builds supported everywhere)
- Optional: `nmap` for active network discovery tests, Node.js (`npx tailwindcss`) if editing `web/templates/`

```bash
go vet ./...
go test -short -count=1 ./...
make build
make build-agent
```

## Engineering Standards

- **No global mutable state** in handlers or engines; pass dependencies explicitly.
- **Standard library testing:** Write table-driven tests using `t.Run` and `t.Helper()` without external assertion libraries.
- **Error conventions:** Lowercase error strings with no trailing punctuation; severity levels are lowercase (`critical`, `high`, `medium`, `low`, `info`).
- **IPv6 safety:** Use `net.JoinHostPort`, never `fmt.Sprintf("%s:%d", host, port)`.
- **Security at boundaries:** Validate untrusted input, parameterize SQL, enforce SSRF protections, and never commit secrets or real customer data.
- **Rebuilt CSS:** If you change classes in `web/templates/`, regenerate `web/static/tailwind.css` before opening a PR.

## Pull Requests

1. Branch from `master` with a focused scope.
2. Run `go vet ./...` and `go test -race -count=1 ./...` on affected packages.
3. Explain *why* the change exists and how it was verified.
