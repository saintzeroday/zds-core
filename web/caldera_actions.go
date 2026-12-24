package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Only the locally prepared research executable is accepted. Updating it also
// requires updating this pin; requests cannot choose a binary or arguments.
const calderaExecutableSHA256 = "743e2e62c4adfb77700f5412cde07d47ce670551acf29bbf69c3989be65a182f"

type calderaJob struct {
	Active  bool
	Action  string
	State   string
	Output  string
	Results []calderaResult
	owner   string
}

type calderaResult struct {
	Technique string
	Output    string
}

var evidenceName = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json$`)

// Only show results from a locally verified evidence record produced by the
// fixed lab. Operation data is never imported into other Core modules.
func calderaResults(binary, output string) []calderaResult {
	parts := strings.Split(output, "; evidence: ")
	if len(parts) != 2 || !strings.Contains(parts[0], "Research operation completed") {
		return nil
	}
	path := strings.TrimSpace(parts[1])
	root := os.Getenv("XDG_STATE_HOME")
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		root = filepath.Join(home, ".local", "state")
	}
	root, err := filepath.Abs(filepath.Join(root, "zds-caldera", "research-evidence"))
	if err != nil || !filepath.IsAbs(path) || filepath.Dir(filepath.Clean(path)) != root || !evidenceName.MatchString(filepath.Base(path)) {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	err = exec.CommandContext(ctx, binary, "evidence", "verify", path).Run()
	cancel()
	if err != nil {
		return nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(file, (2<<20)+1))
	file.Close()
	if err != nil || len(data) > 2<<20 {
		return nil
	}
	var record struct {
		State   string `json:"state"`
		Caldera struct {
			Links []struct {
				AbilityID string `json:"ability_id"`
				Status    int    `json:"status"`
				Result    struct {
					ExitCode string `json:"exit_code"`
					Stdout   string `json:"stdout"`
				} `json:"result"`
			} `json:"links"`
		} `json:"caldera"`
	}
	if json.Unmarshal(data, &record) != nil || record.State != "completed" || len(record.Caldera.Links) != 2 {
		return nil
	}
	techniques := map[string]string{"c2de0177-59a0-4552-9c04-907e17ac887e": "T1082", "e6db073d-c760-4f60-8faa-15f603e6a8b1": "T1057"}
	results := make([]calderaResult, 0, 2)
	for _, link := range record.Caldera.Links {
		technique, ok := techniques[link.AbilityID]
		if !ok || link.Status != 0 || link.Result.ExitCode != "0" || len(link.Result.Stdout) > 131072 {
			return nil
		}
		delete(techniques, link.AbilityID)
		results = append(results, calderaResult{Technique: technique, Output: link.Result.Stdout})
	}
	return results
}

func (s *Server) calderaSnapshot() calderaJob {
	s.calderaMu.Lock()
	defer s.calderaMu.Unlock()
	return s.calderaJob
}

func (s *Server) calderaSnapshotFor(r *http.Request) calderaJob {
	job := s.calderaSnapshot()
	cookie, err := r.Cookie("zds_web_session")
	if err != nil || job.owner == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(job.owner)) != 1 {
		return calderaJob{}
	}
	return job
}

// State-changing controls require an authenticated browser session, CSRF,
// an exact loopback host/origin, and a direct loopback peer. A remote API key
// alone is deliberately insufficient to provide local approval.
func (s *Server) authorizeCalderaAction(w http.ResponseWriter, r *http.Request) bool {
	if s.apiKey == "" || !s.checkCSRF(r) {
		http.Error(w, "a signed-in local browser session is required", http.StatusForbidden)
		return false
	}
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(peer) == nil || !net.ParseIP(peer).IsLoopback() {
		http.Error(w, "local access required", http.StatusForbidden)
		return false
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil || (host != "127.0.0.1" && host != "::1" && host != "localhost") {
		http.Error(w, "local host required", http.StatusForbidden)
		return false
	}
	origin, err := url.Parse(r.Header.Get("Origin"))
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if err != nil || origin.Scheme != scheme || origin.Host != r.Host || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return false
	}
	return true
}

func verifiedCalderaExecutable() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("local CALDERA executable is unavailable")
	}
	path := filepath.Join(home, "projects", "zds-caldera", "artifacts", "macos-arm64", "zds-caldera")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 100<<20 {
		return "", errors.New("local CALDERA executable is unavailable or unsafe")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("local CALDERA executable is unavailable")
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(file, (100<<20)+1)); err != nil {
		return "", errors.New("cannot verify local CALDERA executable")
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(calderaExecutableSHA256)) != 1 {
		return "", errors.New("local CALDERA executable does not match the verified build")
	}
	return path, nil
}

// limitedBuffer prevents subprocess output from consuming unbounded memory.
type limitedBuffer struct{ value []byte }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := 4096 - len(b.value); remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
		}
		b.value = append(b.value, p...)
	}
	return n, nil
}

func (s *Server) startCalderaJob(owner, action string, args ...string) bool {
	s.calderaMu.Lock()
	if s.calderaJob.Active {
		s.calderaMu.Unlock()
		return false
	}
	s.calderaJob = calderaJob{Active: true, Action: action, State: "running", owner: owner}
	s.calderaMu.Unlock()
	go func() {
		state, output := "completed", ""
		var results []calderaResult
		path, err := verifiedCalderaExecutable()
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, path, args...)
			var stdout, stderr limitedBuffer
			command.Stdout = &stdout
			command.Stderr = &stderr
			err = command.Run()
			output = strings.TrimSpace(string(stdout.value))
			if err != nil && output == "" {
				switch strings.TrimSpace(string(stderr.value)) {
				case "error: local research policy missing or invalid; run lab init --enable-research-policy":
					output = "Local research policy is missing or invalid. Initialize the local lab policy first."
				case "local policy denied the research operation":
					output = "Local policy denied the research operation."
				case "another research operation is running":
					output = "Another research operation is running."
				}
			}
			if err == nil && action == "lab" {
				results = calderaResults(path, output)
			}
			if ctx.Err() != nil && action == "lab" {
				cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 20*time.Second)
				cleanupErr := exec.CommandContext(cleanupCtx, path, "lab", "stop").Run()
				cleanupCancel()
				if cleanupErr != nil {
					output = "The lab timed out and cleanup could not be verified. Run the local lab recovery command."
				} else {
					output = "The lab timed out and the local stop command completed."
				}
			}
		}
		if err != nil {
			state = "failed"
			if output == "" {
				output = "Unable to complete the local CALDERA action. Check the local installation and policy."
			}
		}
		s.calderaMu.Lock()
		s.calderaJob = calderaJob{Action: action, State: state, Output: output, Results: results, owner: owner}
		s.calderaMu.Unlock()
	}()
	return true
}

func (s *Server) handleCalderaStart(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if !s.authorizeCalderaAction(w, r) {
		return
	}
	cookie, _ := r.Cookie("zds_web_session")
	if !s.startCalderaJob(cookie.Value, "start", "start") {
		http.Error(w, "another CALDERA action is running", http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/caldera", http.StatusSeeOther)
}

func (s *Server) handleCalderaInit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if !s.authorizeCalderaAction(w, r) {
		return
	}
	if r.FormValue("approve") != "yes" {
		http.Error(w, "local approval is required", http.StatusForbidden)
		return
	}
	cookie, _ := r.Cookie("zds_web_session")
	if !s.startCalderaJob(cookie.Value, "enable lab policy", "lab", "init", "--enable-research-policy") {
		http.Error(w, "another CALDERA action is running", http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/caldera", http.StatusSeeOther)
}

func (s *Server) handleCalderaRun(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if !s.authorizeCalderaAction(w, r) {
		return
	}
	if r.FormValue("approve") != "yes" {
		http.Error(w, "local approval is required", http.StatusForbidden)
		return
	}
	cookie, _ := r.Cookie("zds_web_session")
	if !s.startCalderaJob(cookie.Value, "lab", "lab", "run", "--approve-benign-lab") {
		http.Error(w, "another CALDERA action is running", http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/caldera", http.StatusSeeOther)
}

// Emergency stop is independent of the active job, so it can interrupt a run.
func (s *Server) handleCalderaStop(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if !s.authorizeCalderaAction(w, r) {
		return
	}
	path, err := verifiedCalderaExecutable()
	if err != nil {
		http.Error(w, "local CALDERA executable unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, path, "lab", "stop").Run(); err != nil {
		http.Error(w, "could not stop the CALDERA lab", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/caldera", http.StatusSeeOther)
}
