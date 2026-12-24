package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/store"
)

func findCheck(r *doctorReport, section, name string) *doctorCheck {
	for i := range r.Checks {
		if r.Checks[i].Section == section && r.Checks[i].Name == name {
			return &r.Checks[i]
		}
	}
	return nil
}

func TestDoctorExitCode(t *testing.T) {
	tests := []struct {
		statuses []string
		want     int
	}{
		{[]string{doctorOK, doctorInfo}, 0},
		{[]string{doctorOK, doctorWarn}, 1},
		{[]string{doctorWarn, doctorError, doctorOK}, 2},
	}
	for _, tt := range tests {
		r := &doctorReport{}
		for _, s := range tt.statuses {
			r.add("x", "y", s, "")
		}
		if got := r.exitCode(); got != tt.want {
			t.Errorf("exitCode(%v) = %d, want %d", tt.statuses, got, tt.want)
		}
	}
}

func TestDoctorFlagsWorldReadableDBAndHidesKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	dir := t.TempDir()
	withDBPath(t, filepath.Join(dir, dbFileName))
	t.Setenv("ZDS_API_KEY", "")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatal(err)
	}
	const secret = "doctor-secret-key-0123456789"
	if err := os.WriteFile(apiKeyPath(), []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	r := runDoctor(false)

	if c := findCheck(r, "data", dbFileName); c == nil || c.Status != doctorError {
		t.Errorf("world-readable db check = %+v, want error", c)
	}
	if c := findCheck(r, "auth", "api key"); c == nil || c.Status != doctorOK {
		t.Errorf("api key check = %+v, want ok", c)
	}
	out, _ := json.Marshal(r)
	if strings.Contains(string(out), secret) {
		t.Error("doctor report contains the API key value")
	}
	if r.exitCode() != 2 {
		t.Errorf("exitCode() = %d, want 2", r.exitCode())
	}
	fi, _ := os.Stat(dbPath)
	if fi.Mode().Perm() != 0o644 {
		t.Error("doctor changed the database mode; it must be read-only")
	}
}

func TestDoctorRejectsPlaceholderKey(t *testing.T) {
	withDBPath(t, filepath.Join(t.TempDir(), dbFileName))
	t.Setenv("ZDS_API_KEY", "CHANGE_ME")
	r := runDoctor(false)
	if c := findCheck(r, "auth", "api key"); c == nil || c.Status != doctorError {
		t.Errorf("CHANGE_ME key check = %+v, want error", c)
	}
}
