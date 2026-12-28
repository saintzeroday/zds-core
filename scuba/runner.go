package scuba

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// RunnerOptions configures an invocation of ScubaGear or ScubaGoggles.
type RunnerOptions struct {
	Suite      string   // SuiteM365 or SuiteGWS
	OutDir     string   // where the tool should drop its ScubaResults.json
	Tenant     string   // M365 tenant or GWS organization name
	Products   []string // optional product filter ("*" means all)
	ExtraArgs  []string // pass-through extra args
	Executable string   // override path to the tool binary (pwsh, scubagoggles)
	ConfigFile string   // path to a tool-specific config (yaml)
}

// ErrToolNotInstalled is returned when ScubaGear/Goggles isn't on PATH.
var ErrToolNotInstalled = errors.New("scuba: assessment tool not installed; see https://github.com/cisagov/")

// Run invokes ScubaGear (M365) or ScubaGoggles (GWS) and returns the parsed
// Report. If the tool isn't installed, returns ErrToolNotInstalled — the caller
// can fall back to ingesting an existing JSON via ParseReportFile.
func Run(ctx context.Context, opts RunnerOptions) (*Report, error) {
	if opts.OutDir == "" {
		dir, err := os.MkdirTemp("", "scuba-*")
		if err != nil {
			return nil, fmt.Errorf("scuba: temp dir: %w", err)
		}
		opts.OutDir = dir
	}
	switch opts.Suite {
	case SuiteM365:
		return runScubaGear(ctx, opts)
	case SuiteGWS:
		return runScubaGoggles(ctx, opts)
	default:
		return nil, fmt.Errorf("scuba: unknown suite %q", opts.Suite)
	}
}

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func validateScubaProducts(products []string) (string, error) {
	if len(products) == 0 {
		return "'*'", nil
	}
	quoted := make([]string, 0, len(products))
	for _, p := range products {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		for _, r := range p {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '*' || r == '_' || r == '-') {
				return "", fmt.Errorf("scuba: invalid product name %q", p)
			}
		}
		quoted = append(quoted, psSingleQuote(p))
	}
	if len(quoted) == 0 {
		return "'*'", nil
	}
	return strings.Join(quoted, ","), nil
}

func runScubaGear(ctx context.Context, opts RunnerOptions) (*Report, error) {
	pwsh := opts.Executable
	if pwsh == "" {
		pwsh = "pwsh"
	}
	if _, err := exec.LookPath(pwsh); err != nil {
		return nil, ErrToolNotInstalled
	}
	products, err := validateScubaProducts(opts.Products)
	if err != nil {
		return nil, err
	}
	// Single-quoted PowerShell strings prevent $(...) subexpression evaluation.
	script := fmt.Sprintf(
		"Import-Module ScubaGear; Invoke-SCuBA -ProductNames @(%s) -OutPath %s",
		products, psSingleQuote(opts.OutDir),
	)
	if opts.Tenant != "" {
		script += fmt.Sprintf(" -Organization %s", psSingleQuote(opts.Tenant))
	}
	if opts.ConfigFile != "" {
		script += fmt.Sprintf(" -ConfigFilePath %s", psSingleQuote(opts.ConfigFile))
	}
	args := append([]string{"-Command", script}, opts.ExtraArgs...)
	cmd := exec.CommandContext(ctx, pwsh, args...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("scuba: ScubaGear failed: %w", err)
	}
	return findAndParseReport(opts.OutDir, opts.Tenant)
}

func runScubaGoggles(ctx context.Context, opts RunnerOptions) (*Report, error) {
	exe := opts.Executable
	if exe == "" {
		exe = "scubagoggles"
	}
	if _, err := exec.LookPath(exe); err != nil {
		return nil, ErrToolNotInstalled
	}
	args := []string{"run"}
	if len(opts.Products) > 0 && opts.Products[0] != "*" {
		args = append(args, "--baselines")
		args = append(args, opts.Products...)
	}
	args = append(args, "--outputpath", opts.OutDir)
	if opts.ConfigFile != "" {
		args = append(args, "--config", opts.ConfigFile)
	}
	args = append(args, opts.ExtraArgs...)
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("scuba: ScubaGoggles failed: %w", err)
	}
	return findAndParseReport(opts.OutDir, opts.Tenant)
}

func findAndParseReport(dir, tenant string) (*Report, error) {
	candidates := []string{
		filepath.Join(dir, "ScubaResults.json"),
		filepath.Join(dir, "ScubaGoggles", "ScubaResults.json"),
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "*", "ScubaResults.json"))
	candidates = append(candidates, matches...)
	for _, p := range candidates {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		defer f.Close()
		return ParseReportFile(f, filepath.Base(p), tenant)
	}
	return nil, fmt.Errorf("scuba: no ScubaResults.json found under %s", dir)
}
