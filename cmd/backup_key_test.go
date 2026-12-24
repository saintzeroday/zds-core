package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/saintzeroday/zds-core/backup"
	"github.com/saintzeroday/zds-core/model"
)

func TestBackupSigningKeyNotPathDerived(t *testing.T) {
	dir := t.TempDir()
	withDBPath(t, filepath.Join(dir, "zds-core.db"))
	t.Setenv("ZDS_BACKUP_KEY", "")

	key, src, err := backupSigningKey("")
	if err != nil {
		t.Fatalf("backupSigningKey() error = %v", err)
	}
	if bytes.Equal(key, legacyBackupKey(dbPath)) {
		t.Fatal("backupSigningKey() returned the path-derived legacy key")
	}
	if len(key) != 64 {
		t.Errorf("generated key length = %d, want 64 hex chars", len(key))
	}
	if src != "key file "+filepath.Join(dir, backupKeyFileName) {
		t.Errorf("source = %q, want key file", src)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(dir, backupKeyFileName))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("backup.key mode = %o, want 600", fi.Mode().Perm())
		}
	}
	again, _, _ := backupSigningKey("")
	if !bytes.Equal(again, key) {
		t.Error("second backupSigningKey() generated a different key, want the stored one")
	}
}

func TestBackupSigningKeyPrecedence(t *testing.T) {
	withDBPath(t, filepath.Join(t.TempDir(), "zds-core.db"))
	t.Setenv("ZDS_BACKUP_KEY", "env-backup-key")
	if k, src, _ := backupSigningKey("flag-backup-key"); string(k) != "flag-backup-key" || src != "--key flag" {
		t.Errorf("flag: got %q from %q", k, src)
	}
	if k, src, _ := backupSigningKey(""); string(k) != "env-backup-key" || src != "ZDS_BACKUP_KEY" {
		t.Errorf("env: got %q from %q", k, src)
	}
}

func TestClassifyBackupSignature(t *testing.T) {
	path := "zds-core.db"
	current := []byte("0123456789abcdef0123456789abcdef")

	valid := &model.BackupEntry{DataJSON: `[{"a":1}]`}
	backup.SealBackup(valid, "", current)
	legacy := &model.BackupEntry{DataJSON: `[{"a":2}]`}
	backup.SealBackup(legacy, "", legacyBackupKey(path))
	forged := &model.BackupEntry{DataJSON: `[{"a":3}]`}
	backup.SealBackup(forged, "", []byte("some other key"))

	tests := []struct {
		name string
		e    *model.BackupEntry
		want string
	}{
		{"current key", valid, sigValid},
		{"legacy path key", legacy, sigLegacy},
		{"unknown key", forged, sigInvalid},
	}
	for _, tt := range tests {
		if got := classifyBackupSignature(tt.e, current, path); got != tt.want {
			t.Errorf("classifyBackupSignature(%s) = %q, want %q", tt.name, got, tt.want)
		}
	}
}
