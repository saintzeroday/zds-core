package shadowbuilder

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"runtime"
	"strings"
)

// EndpointConfig governs an endpoint scan. The scan REFUSES to run unless
// Consented is true — the agent runs only on enrolled+consented endpoints. Roots
// are the user-writable locations to scan; system/standard-install paths are
// skipped. Nothing leaves the host except redacted metadata.
type EndpointConfig struct {
	Consented   bool     // consent gate; false = refuse
	Roots       []string // user-writable dirs (home, Desktop, Documents, Downloads, projects)
	Hostname    string   // endpoint hostname recorded on findings
	MaxFileSize int64    // per-file read cap (bytes); 0 -> 1MB default
}

// skipDirNames are never descended into — dependency/build/VCS dirs and virtual
// environments would otherwise swamp the scan with non-self-built code.
var skipDirNames = map[string]bool{
	"node_modules": true, ".git": true, ".venv": true, "venv": true,
	"__pycache__": true, ".tox": true, "site-packages": true, "vendor": true,
	".cache": true, "dist-info": true,
}

// guiImportRe detects a Python file importing a desktop GUI framework — a strong
// signal of a self-built local app rather than a library.
var guiImportRe = regexp.MustCompile(`(?m)^\s*(?:import|from)\s+(tkinter|customtkinter|PyQt5|PyQt6|PySide2|PySide6|kivy|wx)\b`)

// markerKind classifies a marker filename into a platform/runtime hint.
func markerKind(name string) (platform, runtime string, ok bool) {
	switch strings.ToLower(name) {
	case "requirements.txt", "pyproject.toml", "pipfile":
		return "python", "python", true
	case "package.json":
		return "node", "node", true
	case "tauri.conf.json":
		return "tauri", "rust", true
	case "main.spec":
		return "pyinstaller", "python", true
	}
	if strings.HasSuffix(name, ".spec") { // PyInstaller spec
		return "pyinstaller", "python", true
	}
	return "", "", false
}

// DefaultEndpointRoots returns sensible user-writable scan roots for the current
// OS, skipping system/standard-install locations.
func DefaultEndpointRoots() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	subs := []string{"", "Desktop", "Documents", "Downloads", "Projects", "projects", "src", "dev"}
	var roots []string
	for _, s := range subs {
		p := home
		if s != "" {
			p = path.Join(home, s)
		}
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			roots = append(roots, p)
		}
	}
	_ = runtime.GOOS // roots are derived from the home dir, which is cross-platform
	return roots
}

// ScanEndpoint scans the configured roots on the local host and returns
// metadata-only ShadowApp records (source=endpoint). It refuses without consent.
// Risk is scored with the supplied weights. Reachability is not applicable to
// local apps. The caller pushes the results to the shared store.
func ScanEndpoint(cfg EndpointConfig, w RiskWeights) ([]*ShadowApp, error) {
	if !cfg.Consented {
		return nil, fmt.Errorf("shadowbuilder: endpoint not consented; refusing to scan")
	}
	if cfg.Hostname == "" {
		cfg.Hostname, _ = os.Hostname()
	}
	var apps []*ShadowApp
	for _, root := range cfg.Roots {
		found, err := scanFS(os.DirFS(root), root, cfg, w)
		if err != nil {
			continue // a bad root shouldn't abort the whole scan
		}
		apps = append(apps, found...)
	}
	return apps, nil
}

// scanFS is the testable core: it walks an fs.FS, groups self-built app
// directories, and assesses each one locally. rootLabel is prefixed onto the
// recorded path so findings point back to the real filesystem location.
func scanFS(fsys fs.FS, rootLabel string, cfg EndpointConfig, w RiskWeights) ([]*ShadowApp, error) {
	maxSize := cfg.MaxFileSize
	if maxSize <= 0 {
		maxSize = 1 << 20 // 1MB
	}

	// First pass: find app-root directories (dirs containing a marker file) and
	// dirs containing a GUI-importing .py file.
	appDirs := make(map[string]*ShadowApp) // dir -> app

	walkErr := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirNames[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		dir := path.Dir(p)
		name := d.Name()

		if plat, rt, ok := markerKind(name); ok {
			ensureApp(appDirs, dir, rootLabel, cfg.Hostname, plat, rt)
		}

		// GUI-importing python file is itself a marker.
		if strings.HasSuffix(strings.ToLower(name), ".py") {
			content := readBounded(fsys, p, maxSize)
			if guiImportRe.MatchString(content) {
				app := ensureApp(appDirs, dir, rootLabel, cfg.Hostname, "python-gui", "python")
				app.Platform = "python-gui"
			}
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	// Second pass: assess each app directory's files for creds, connected
	// systems, and governance posture.
	var out []*ShadowApp
	for dir, app := range appDirs {
		assessEndpointDir(fsys, dir, app, maxSize)
		w.Score(app)
		out = append(out, app)
	}
	return out, nil
}

// ensureApp returns the ShadowApp for a directory, creating it on first sight.
func ensureApp(m map[string]*ShadowApp, dir, rootLabel, hostname, platform, rt string) *ShadowApp {
	if app, ok := m[dir]; ok {
		return app
	}
	full := path.Join(rootLabel, dir)
	name := path.Base(dir)
	if name == "." || name == "" {
		name = path.Base(rootLabel)
	}
	app := &ShadowApp{
		Source:         SourceEndpoint,
		Confidence:     ConfidenceCorporate, // it's on a managed, enrolled endpoint
		Name:           name,
		Platform:       platform,
		Runtime:        rt,
		Host:           hostname,
		Path:           full,
		Reachability:   ReachNotApplicable,
		AuthPosture:    AuthUnknown,
		LifecycleState: LifecycleNew,
	}
	m[dir] = app
	return app
}

// assessEndpointDir reads the (shallow) files in an app directory and fills in
// redacted credentials, connected systems, and a sensitive-data flag. Source is
// read locally and NEVER exfiltrated — only metadata survives on the ShadowApp.
func assessEndpointDir(fsys fs.FS, dir string, app *ShadowApp, maxSize int64) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return
	}
	credByHash := make(map[string]bool)
	sysSeen := make(map[string]bool)

	for _, e := range entries {
		if e.IsDir() || !isInterestingFile(e.Name()) {
			continue
		}
		p := path.Join(dir, e.Name())
		content := readBounded(fsys, p, maxSize)
		if content == "" {
			continue
		}

		// Redact credentials (fingerprints only).
		for _, fp := range Redact(content, e.Name()) {
			if !credByHash[fp.Hash] {
				credByHash[fp.Hash] = true
				app.EmbeddedCredentials = append(app.EmbeddedCredentials, fp)
			}
		}
		// Connected systems (reuse the external assessor's extractor).
		for _, c := range extractConnectedSystems(content) {
			k := c.Kind + "|" + c.Identifier
			if !sysSeen[k] {
				sysSeen[k] = true
				app.ConnectedSystems = append(app.ConnectedSystems, c)
			}
		}
		// Sensitive data handling in source.
		if containsAny(strings.ToLower(content), sensitiveFieldMarkers) {
			app.SensitiveSurface = true
		}
	}
}

// isInterestingFile reports whether a file is worth reading for assessment —
// source and config, not binaries or media.
func isInterestingFile(name string) bool {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".py"), strings.HasSuffix(lower, ".js"),
		strings.HasSuffix(lower, ".ts"), strings.HasSuffix(lower, ".env"),
		strings.HasSuffix(lower, ".json"), strings.HasSuffix(lower, ".toml"),
		strings.HasSuffix(lower, ".yaml"), strings.HasSuffix(lower, ".yml"),
		strings.HasSuffix(lower, ".ini"), strings.HasSuffix(lower, ".cfg"),
		strings.HasSuffix(lower, ".txt"), strings.HasSuffix(lower, ".sh"):
		return true
	case lower == ".env" || strings.HasPrefix(lower, ".env."):
		return true
	}
	return false
}

// readBounded reads up to maxSize bytes from a file, returning "" on any error.
func readBounded(fsys fs.FS, p string, maxSize int64) string {
	f, err := fsys.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, maxSize)
	n, _ := f.Read(buf)
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}
