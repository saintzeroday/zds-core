// datadir.go resolves where ZDS Core keeps its state. Everything else — the
// ledger (zds-chain/), agent CA, TLS identity, api.key, backup.key and runs/ —
// lives beside the database, so resolving the database path resolves it all.
//
// Precedence (first match wins):
//  1. --db or --data-dir flag
//  2. ZDS_DB or ZDS_DATA_DIR environment variable
//  3. (no config file exists yet; reserved)
//  4. a legacy ./zds-core.db in the working directory (warned)
//  5. a legacy zds-core.db beside the executable (warned)
//  6. the platform default (see platformDefaultDBPath)
package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

const dbFileName = "zds-core.db"

// dataDirFlag is set by --data-dir; dbSource records how dbPath was chosen.
var (
	dataDirFlag string
	dbSource    string
)

// pathEnv abstracts the environment the resolver inspects, for tests.
type pathEnv struct {
	getenv  func(string) string
	cwd     string
	exeDir  string
	exists  func(string) bool
	goos    string
	homeDir string
}

func realPathEnv() pathEnv {
	cwd, _ := os.Getwd()
	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	home, _ := os.UserHomeDir()
	return pathEnv{
		getenv:  os.Getenv,
		cwd:     cwd,
		exeDir:  exeDir,
		exists:  func(p string) bool { _, err := os.Stat(p); return err == nil },
		goos:    runtime.GOOS,
		homeDir: home,
	}
}

// resolveDBPath applies the precedence above. warning is non-empty when a
// legacy location was used.
func resolveDBPath(flagDB, flagDataDir string, env pathEnv) (path, source, warning string, err error) {
	if flagDB != "" && flagDataDir != "" {
		return "", "", "", errors.New("use either --db or --data-dir, not both")
	}
	switch {
	case flagDB != "":
		return flagDB, "--db flag", "", nil
	case flagDataDir != "":
		return filepath.Join(flagDataDir, dbFileName), "--data-dir flag", "", nil
	}
	envDB, envDir := env.getenv("ZDS_DB"), env.getenv("ZDS_DATA_DIR")
	if envDB != "" && envDir != "" {
		return "", "", "", errors.New("set either ZDS_DB or ZDS_DATA_DIR, not both")
	}
	switch {
	case envDB != "":
		return envDB, "ZDS_DB", "", nil
	case envDir != "":
		return filepath.Join(envDir, dbFileName), "ZDS_DATA_DIR", "", nil
	}

	def := platformDefaultDBPath(env)
	for _, legacy := range []struct{ dir, label string }{
		{env.cwd, "working directory"},
		{env.exeDir, "executable directory"},
	} {
		if legacy.dir == "" {
			continue
		}
		p := filepath.Join(legacy.dir, dbFileName)
		if p != def && env.exists(p) {
			return p, "legacy " + legacy.label, fmt.Sprintf(
				"using legacy database %s; to move to the default location run: zds-core data migrate --to %s", p, filepath.Dir(def)), nil
		}
	}
	return def, "platform default", "", nil
}

// platformDefaultDBPath is the per-platform default database location:
//   - Windows: %ProgramData%\zds-core (machine-wide; what the service uses),
//     falling back to %LOCALAPPDATA%\zds-core
//   - macOS: ~/Library/Application Support/zds-core
//   - Linux/other: $XDG_DATA_HOME/zds-core, else ~/.local/share/zds-core.
//     A system service should pass --data-dir /var/lib/zds-core.
func platformDefaultDBPath(env pathEnv) string {
	switch env.goos {
	case "windows":
		base := env.getenv("ProgramData")
		if base == "" {
			base = env.getenv("LOCALAPPDATA")
		}
		if base != "" {
			return filepath.Join(base, "zds-core", dbFileName)
		}
	case "darwin":
		if env.homeDir != "" {
			return filepath.Join(env.homeDir, "Library", "Application Support", "zds-core", dbFileName)
		}
	default:
		if x := env.getenv("XDG_DATA_HOME"); x != "" && filepath.IsAbs(x) {
			return filepath.Join(x, "zds-core", dbFileName)
		}
		if env.homeDir != "" {
			return filepath.Join(env.homeDir, ".local", "share", "zds-core", dbFileName)
		}
	}
	return dbFileName
}

// applyDataPaths resolves dbPath once flags are parsed.
func applyDataPaths() error {
	p, src, warn, err := resolveDBPath(dbPath, dataDirFlag, realPathEnv())
	if err != nil {
		return err
	}
	dbPath, dbSource = p, src
	if warn != "" {
		fmt.Fprintf(os.Stderr, "[!] %s\n", warn)
	}
	return nil
}
