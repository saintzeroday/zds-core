// doctor.go implements "zds-core doctor": a read-only health report of the
// installation — binary, data location and permissions, database, ledger,
// authentication, TLS, network, external tools and AI providers. It never
// prints secret values and never writes: the database is opened read-only
// and a missing ledger or key is reported, not created.
//
// Exit codes: 0 healthy, 1 warnings, 2 errors.
package cmd

import (
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/api"
	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

const (
	doctorOK    = "ok"
	doctorInfo  = "info"
	doctorWarn  = "warn"
	doctorError = "error"
)

type doctorCheck struct {
	Section string `json:"section"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Detail  string `json:"detail"`
}

type doctorReport struct {
	Checks []doctorCheck `json:"checks"`
}

func (r *doctorReport) add(section, name, status, format string, args ...any) {
	r.Checks = append(r.Checks, doctorCheck{section, name, status, fmt.Sprintf(format, args...)})
}

// exitCode maps the worst status to the documented exit code.
func (r *doctorReport) exitCode() int {
	code := 0
	for _, c := range r.Checks {
		switch c.Status {
		case doctorError:
			return 2
		case doctorWarn:
			code = 1
		}
	}
	return code
}

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Read-only diagnostics: data, database, auth, TLS, network, tools (exit 0 ok, 1 warn, 2 error)",
	Run: func(cmd *cobra.Command, _ []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		egress, _ := cmd.Flags().GetBool("egress")
		r := runDoctor(egress)
		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(r)
		} else {
			printDoctor(os.Stdout, r)
		}
		os.Exit(r.exitCode())
	},
}

func runDoctor(egress bool) *doctorReport {
	r := &doctorReport{}
	dataDir := filepath.Dir(dbPath)
	doctorBinary(r)
	doctorData(r, dataDir)
	doctorDatabase(r)
	doctorLedger(r, dataDir)
	doctorAuth(r)
	doctorTLS(r, dataDir)
	doctorNetwork(r, dataDir)
	doctorTools(r)
	doctorProviders(r)
	if egress {
		doctorEgress(r)
	}
	return r
}

func doctorBinary(r *doctorReport) {
	version := rootCmd.Version
	if version == "" {
		version = "dev"
	}
	commit := "unknown"
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				commit = s.Value[:12]
			}
		}
	}
	exe, _ := os.Executable()
	r.add("binary", "version", doctorInfo, "%s (commit %s, %s, %s/%s)", version, commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	r.add("binary", "executable", doctorInfo, "%s", exe)
}

func doctorData(r *doctorReport, dataDir string) {
	r.add("data", "database path", doctorInfo, "%s (chosen by %s)", dbPath, dbSource)
	if strings.HasPrefix(dbSource, "legacy") {
		r.add("data", "location", doctorWarn, "legacy location; move with: zds-core data migrate --to <dir>")
	}
	if fi, err := os.Stat(dataDir); err != nil {
		r.add("data", "data dir", doctorWarn, "%s does not exist yet (created on first use)", dataDir)
	} else if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 && dbSource != "legacy working directory" {
		r.add("data", "data dir mode", doctorWarn, "%s is %o; expected 700", dataDir, fi.Mode().Perm())
	}
	for _, name := range []string{dbFileName, dbFileName + "-wal", dbFileName + "-shm", apiKeyFileName, backupKeyFileName, filepath.Join("tls", "server.key"), filepath.Join("agent-ca", "ca-key.pem")} {
		p := filepath.Join(dataDir, name)
		if filepath.Base(dbPath) != dbFileName && strings.HasPrefix(name, dbFileName) {
			p = dbPath + strings.TrimPrefix(name, dbFileName)
		}
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if runtime.GOOS == "windows" {
			r.add("data", name, doctorInfo, "present (Windows ACLs not inspected; check with icacls)")
			continue
		}
		if m := fi.Mode().Perm(); m&0o077 != 0 {
			r.add("data", name, doctorError, "mode %o is readable by other users; expected 600", m)
		} else {
			r.add("data", name, doctorOK, "mode %o", m)
		}
	}
	if free, err := freeDiskBytes(dataDir); err == nil {
		status := doctorOK
		if free < 1<<30 {
			status = doctorWarn
		}
		r.add("data", "free disk", status, "%.1f GiB free", float64(free)/(1<<30))
	}
}

func doctorDatabase(r *doctorReport) {
	if _, err := os.Stat(dbPath); err != nil {
		r.add("database", "file", doctorInfo, "no database yet (created on first use)")
		return
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro&_pragma=busy_timeout(3000)")
	if err != nil {
		r.add("database", "open", doctorError, "%v", err)
		return
	}
	defer db.Close()
	var check string
	if err := db.QueryRow(`PRAGMA quick_check`).Scan(&check); err != nil || check != "ok" {
		r.add("database", "quick_check", doctorError, "%q %v", check, err)
	} else {
		r.add("database", "quick_check", doctorOK, "ok")
	}
	var journal string
	_ = db.QueryRow(`PRAGMA journal_mode`).Scan(&journal)
	r.add("database", "journal mode", doctorInfo, "%s", journal)

	var version int
	_ = db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version)
	switch latest := store.LatestSchemaVersion(); {
	case version > latest:
		r.add("database", "schema", doctorError, "version %d is newer than this binary (%d); upgrade zds-core", version, latest)
	case version < latest:
		r.add("database", "schema", doctorInfo, "version %d; migrates to %d on next write open", version, latest)
	default:
		r.add("database", "schema", doctorOK, "version %d (current)", version)
	}

	var tenants, noSecret int
	_ = db.QueryRow(`SELECT COUNT(*) FROM tenants`).Scan(&tenants)
	_ = db.QueryRow(`SELECT COUNT(*) FROM tenants WHERE enroll_secret = ''`).Scan(&noSecret)
	r.add("database", "tenants", doctorInfo, "%d", tenants)
	if noSecret > 0 {
		r.add("database", "enrollment secrets", doctorWarn, "%d tenant(s) have no enrollment secret; agents there need the admin API key (issue one on the Tenants page)", noSecret)
	}
}

func doctorLedger(r *doctorReport, dataDir string) {
	dir := filepath.Join(dataDir, "zds-chain")
	if _, err := os.Stat(dir); err != nil {
		r.add("ledger", "embedded", doctorInfo, "no ledger at %s yet (created by serve)", dir)
		return
	}
	// The embedded ledger holds an exclusive file lock while serve runs and
	// opening it waits indefinitely, so bound the check.
	type result struct {
		valid    bool
		brokenAt int64
		err      error
	}
	done := make(chan result, 1)
	go func() {
		anchor, err := chain.Open(dir)
		if err != nil {
			done <- result{err: err}
			return
		}
		if c, ok := anchor.(io.Closer); ok {
			defer c.Close()
		}
		valid, brokenAt, err := anchor.Verify()
		done <- result{valid, brokenAt, err}
	}()
	select {
	case res := <-done:
		switch {
		case res.err != nil:
			r.add("ledger", "verify", doctorError, "%v", res.err)
		case !res.valid:
			r.add("ledger", "verify", doctorError, "chain broken at block %d", res.brokenAt)
		default:
			r.add("ledger", "verify", doctorOK, "embedded ledger at %s intact", dir)
		}
	case <-time.After(3 * time.Second):
		r.add("ledger", "verify", doctorInfo, "ledger at %s is locked (server running?); verify with the server stopped: zds-core chain verify", dir)
	}
}

func doctorAuth(r *doctorReport) {
	source, key := "", ""
	if env := os.Getenv("ZDS_API_KEY"); env != "" {
		source, key = "ZDS_API_KEY", env
	} else if data, err := os.ReadFile(apiKeyPath()); err == nil {
		source, key = "key file "+apiKeyPath(), strings.TrimSpace(string(data))
	}
	switch {
	case source == "":
		r.add("auth", "api key", doctorInfo, "none yet; serve generates %s on first start", apiKeyPath())
	case validateAPIKey(key) != nil:
		r.add("auth", "api key", doctorError, "from %s: %v", source, validateAPIKey(key))
	default:
		r.add("auth", "api key", doctorOK, "from %s (%d chars)", source, len(key))
	}
	if args, ok := installedServiceArgs(); ok {
		if strings.Contains(args, "api-key") {
			r.add("auth", "service command line", doctorError, "the installed service passes an API key on its command line; reinstall so it uses the key file")
		}
		if strings.Contains(args, "no-auth") {
			r.add("auth", "service command line", doctorError, "the installed service runs with --no-auth")
		}
	}
}

func doctorTLS(r *doctorReport, dataDir string) {
	data, err := os.ReadFile(filepath.Join(dataDir, "tls", "server.crt"))
	if err != nil {
		r.add("tls", "identity", doctorInfo, "no stored self-signed identity (serve --tls creates one; --tls-cert/--tls-key override)")
	} else if block, _ := pem.Decode(data); block == nil {
		r.add("tls", "identity", doctorError, "stored certificate is not PEM")
	} else if cert, err := x509.ParseCertificate(block.Bytes); err != nil {
		r.add("tls", "identity", doctorError, "stored certificate unreadable: %v", err)
	} else {
		status := doctorOK
		switch left := time.Until(cert.NotAfter); {
		case left < 0:
			status = doctorError
		case left < 30*24*time.Hour:
			status = doctorWarn
		}
		r.add("tls", "identity", status, "expires %s, pin sha256:%s", cert.NotAfter.Format("2006-01-02"), api.CertPinFromPEM(data))
	}
	if _, err := os.Stat(filepath.Join(dataDir, "agent-ca", "ca-cert.pem")); err == nil {
		r.add("tls", "mTLS agent CA", doctorInfo, "present")
	}
}

func doctorNetwork(r *doctorReport, dataDir string) {
	bind, src := resolveBind("")
	if args, ok := installedServiceArgs(); ok && strings.Contains(args, "bind") {
		r.add("network", "service", doctorInfo, "installed service arguments: %s", args)
	}
	if isLoopbackHost(bind) {
		r.add("network", "bind", doctorOK, "%s (%s): local only", bind, src)
		return
	}
	status := doctorWarn
	if _, err := os.Stat(filepath.Join(dataDir, "tls", "server.crt")); err == nil {
		status = doctorInfo
	}
	r.add("network", "bind", status, "%s (%s): reachable from the network; run serve with --tls", bind, src)
}

// doctorTool describes an external program and what needs it.
type doctorTool struct {
	name, feature string
	goos          []string // empty = all platforms
	important     bool     // missing is a warning rather than info
}

var doctorToolList = []doctorTool{
	{"nmap", "discovery and port scans", nil, true},
	{"git", "execution plane repositories", nil, false},
	{"pwsh", "SCuBA M365 assessment", nil, false},
	{"scubagoggles", "SCuBA Google Workspace assessment", nil, false},
	{"claude", "claude-cli model provider", []string{"linux"}, false},
	{"codex", "codex-cli model provider", []string{"linux"}, false},
	{"podman", "isolated execution", []string{"linux"}, false},
	{"/usr/bin/prlimit", "model-provider process isolation", []string{"linux"}, false},
	{"rpm", "agent package inventory (RPM)", []string{"linux"}, false},
	{"dpkg-query", "agent package inventory (Debian)", []string{"linux"}, false},
	{"systemctl", "agent service inventory", []string{"linux"}, false},
	{"xdpyinfo", "agent remote desktop capture (X11)", []string{"linux"}, false},
	{"xwd", "agent remote desktop capture (X11)", []string{"linux"}, false},
	{"import", "agent remote desktop capture (ImageMagick)", []string{"linux"}, false},
	{"xdotool", "agent remote desktop input", []string{"linux"}, false},
	{"screencapture", "agent remote desktop capture", []string{"darwin"}, false},
	{"cliclick", "agent remote desktop input", []string{"darwin"}, false},
	{"osascript", "agent remote desktop input", []string{"darwin"}, false},
	{"powershell", "agent collectors and commands", []string{"windows"}, false},
	{"netstat", "agent network collectors", []string{"windows"}, false},
}

func doctorTools(r *doctorReport) {
	for _, t := range doctorToolList {
		if len(t.goos) > 0 && !contains(t.goos, runtime.GOOS) {
			continue
		}
		path, err := exec.LookPath(t.name)
		switch {
		case err == nil:
			r.add("tools", t.name, doctorOK, "%s (%s)", path, t.feature)
		case t.important:
			r.add("tools", t.name, doctorWarn, "not found: %s unavailable", t.feature)
		default:
			r.add("tools", t.name, doctorInfo, "not found: %s unavailable", t.feature)
		}
	}
}

func doctorProviders(r *doctorReport) {
	for _, name := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "XAI_API_KEY"} {
		state := "not set"
		if os.Getenv(name) != "" {
			state = "set"
		}
		r.add("providers", name, doctorInfo, "%s (optional; only repair --live uses a provider)", state)
	}
}

func doctorEgress(r *doctorReport) {
	client := &http.Client{Timeout: 5 * time.Second}
	for _, u := range []string{
		"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		"https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1",
		"https://epss.empiricalsecurity.com/",
	} {
		resp, err := client.Head(u)
		if err != nil {
			r.add("egress", u, doctorWarn, "unreachable: %v", err)
			continue
		}
		resp.Body.Close()
		r.add("egress", u, doctorOK, "HTTP %d", resp.StatusCode)
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func printDoctor(w io.Writer, r *doctorReport) {
	marks := map[string]string{doctorOK: "[ok]  ", doctorInfo: "[--]  ", doctorWarn: "[WARN]", doctorError: "[FAIL]"}
	section := ""
	for _, c := range r.Checks {
		if c.Section != section {
			section = c.Section
			fmt.Fprintf(w, "\n%s\n", strings.ToUpper(section))
		}
		fmt.Fprintf(w, "  %s %-22s %s\n", marks[c.Status], c.Name, c.Detail)
	}
	fmt.Fprintf(w, "\nresult: %s\n", map[int]string{0: "healthy", 1: "warnings", 2: "errors"}[r.exitCode()])
}

func init() {
	doctorCmd.Flags().Bool("json", false, "print the report as JSON")
	doctorCmd.Flags().Bool("egress", false, "also check connectivity to the vulnerability feeds (5s timeout each)")
	rootCmd.AddCommand(doctorCmd)
}
