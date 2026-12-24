package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/connector/malcolm"
)

// The operator installs this reviewed manager and its private Python environment.
// Browser requests cannot choose executable paths, commands, profiles or flags.
// This entry-script pin is not an attestation of its interpreter/dependencies.
const malcolmManagerSHA256 = "c85852e8f5dac2dc873aaa235cd5da9eb4a670a2e6b9c2b9852072365f8e0d1b"

type malcolmRuntimeJob struct {
	Active  bool   `json:"active"`
	Action  string `json:"action"`
	State   string `json:"state"`
	Message string `json:"message"`
	owner   string
}

type malcolmManager struct{ root, script, python, home string }

func verifyMalcolmScript(path, expected string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 256<<10 {
		return errors.New("prepared Malcolm manager is unavailable or unsafe")
	}
	f, err := os.Open(path)
	if err != nil {
		return errors.New("prepared Malcolm manager is unavailable")
	}
	defer f.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, io.LimitReader(f, (256<<10)+1)); err != nil {
		return errors.New("cannot verify prepared Malcolm manager")
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return errors.New("prepared Malcolm manager differs from the reviewed version")
	}
	return nil
}

func verifiedMalcolmManager() (malcolmManager, error) {
	var manager malcolmManager
	if strings.TrimSuffix(os.Getenv("ZDS_MALCOLM_URL"), "/") != "https://127.0.0.1:8444" {
		return manager, errors.New("runtime controls require the prepared local Malcolm connection")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return manager, errors.New("local Malcolm workspace is unavailable")
	}
	root := os.Getenv("ZDS_MALCOLM_WORKSPACE")
	if root == "" {
		root = filepath.Join(home, "projects", "zds-malcolm")
	}
	if runtimeHome := os.Getenv("ZDS_MALCOLM_RUNTIME_HOME"); runtimeHome != "" {
		home = runtimeHome
	}
	if !filepath.IsAbs(root) || !filepath.IsAbs(home) {
		return manager, errors.New("local Malcolm workspace and runtime home must be absolute")
	}
	root = filepath.Clean(root)
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || resolved != root {
		return manager, errors.New("local Malcolm workspace must be a real directory")
	}
	for _, directory := range []string{root, filepath.Join(root, ".venv"), filepath.Join(root, ".venv", "bin")} {
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return manager, errors.New("local Malcolm workspace is unavailable or unsafe")
		}
	}
	script := filepath.Join(root, "manage.py")
	if err := verifyMalcolmScript(script, malcolmManagerSHA256); err != nil {
		return manager, err
	}
	python, err := filepath.EvalSymlinks(filepath.Join(root, ".venv", "bin", "python"))
	if err != nil {
		return manager, errors.New("prepared Malcolm interpreter is unavailable")
	}
	info, err := os.Stat(python)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0111 == 0 {
		return manager, errors.New("prepared Malcolm interpreter is unavailable or unsafe")
	}
	// Preserve the venv entry path: resolving its symlink for execution would lose
	// pyvenv.cfg discovery and use the system Python's package environment.
	return malcolmManager{root: root, script: script, python: filepath.Join(root, ".venv", "bin", "python"), home: home}, nil
}

func runMalcolmRuntimeAction(ctx context.Context, action string) error {
	command := map[string]string{"start": "up", "stop": "stop", "check": "wait-ready"}[action]
	if command == "" {
		return errors.New("unsupported local Malcolm action")
	}
	manager, err := verifiedMalcolmManager()
	if err != nil {
		return err
	}
	timeout := "300"
	if action == "check" {
		timeout = "30"
	}
	cmd := exec.CommandContext(ctx, manager.python, "-I", manager.script, command, "--timeout", timeout)
	cmd.Dir = manager.root
	cmd.Env = []string{"HOME=" + manager.home, "PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR=" + os.TempDir()}
	// Upstream startup output can contain configuration details. Show only fixed
	// state messages in the dashboard; never forward subprocess output or secrets.
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	cmd.WaitDelay = 2 * time.Second
	return cmd.Run()
}

func (s *Server) malcolmRuntimeSnapshotFor(r *http.Request) malcolmRuntimeJob {
	s.malcolmRuntimeMu.Lock()
	defer s.malcolmRuntimeMu.Unlock()
	cookie, err := r.Cookie("zds_web_session")
	if err != nil || s.malcolmRuntimeJob.owner == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(s.malcolmRuntimeJob.owner)) != 1 {
		return malcolmRuntimeJob{}
	}
	return s.malcolmRuntimeJob
}

func (s *Server) startMalcolmRuntimeJob(owner, action string) bool {
	s.malcolmRuntimeMu.Lock()
	if s.malcolmRuntimeJob.Active {
		s.malcolmRuntimeMu.Unlock()
		return false
	}
	s.malcolmRuntimeJob = malcolmRuntimeJob{Active: true, Action: action, State: "running", owner: owner}
	runner := s.malcolmRuntimeRun
	if runner == nil {
		runner = runMalcolmRuntimeAction
	}
	s.malcolmRuntimeMu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
		defer cancel()
		err := runner(ctx, action)
		state, message := "completed", map[string]string{
			"start": "Malcolm started; offline capture workers are connected.",
			"stop":  "Malcolm stopped. Captures and imported evidence are retained.",
			"check": "Arkime, Zeek and Suricata capture workers are connected.",
		}[action]
		if err != nil {
			state, message = "failed", "The local action could not complete. Check the prepared installation and runtime status."
		}
		s.malcolmRuntimeMu.Lock()
		s.malcolmRuntimeJob = malcolmRuntimeJob{Action: action, State: state, Message: message, owner: owner}
		s.malcolmRuntimeMu.Unlock()
	}()
	return true
}

func (s *Server) handleMalcolmRuntime(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid local runtime request", http.StatusBadRequest)
		return
	}
	if !s.authorizeMalcolmImport(r) {
		http.Error(w, "a signed-in local browser and same-origin CSRF token are required", http.StatusForbidden)
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/malcolm/runtime/")
	if action != "start" && action != "stop" && action != "check" {
		http.NotFound(w, r)
		return
	}
	cookie, _ := r.Cookie("zds_web_session")
	if !s.startMalcolmRuntimeJob(cookie.Value, action) {
		http.Error(w, "another local Malcolm action is running", http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/malcolm", http.StatusSeeOther)
}

func (s *Server) handleMalcolmRuntimeStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	cookie, err := r.Cookie("zds_web_session")
	if err != nil || s.apiKey == "" || !s.ValidateSession(cookie.Value) {
		http.Error(w, "a signed-in browser session is required", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	job := s.malcolmRuntimeSnapshotFor(r)
	result := struct {
		malcolmRuntimeJob
		Connected         *bool           `json:"connected,omitempty"`
		Health            *malcolm.Status `json:"health,omitempty"`
		ControlsAvailable *bool           `json:"controls_available,omitempty"`
	}{malcolmRuntimeJob: job}
	if job.Action != "" && !job.Active {
		_, managerErr := verifiedMalcolmManager()
		available := managerErr == nil
		result.ControlsAvailable = &available
		connected := false
		result.Connected = &connected
		if client, err := malcolm.FromEnv(); err == nil {
			defer client.Close()
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			health, err := client.Status(ctx)
			cancel()
			if err == nil {
				connected = true
				result.Health = &health
			}
		}
	}
	json.NewEncoder(w).Encode(result)
}
