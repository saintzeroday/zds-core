// Package secfile writes and restricts files that hold secrets or sensitive
// data (API keys, signing keys, TLS keys, the database) so that only the
// owning account — and on Windows, SYSTEM and Administrators — can read them.
//
// Unix: directories 0700, files 0600. Windows: a protected DACL granting full
// control to SYSTEM, BUILTIN\Administrators and the current user only, so
// nothing is inherited from a broader parent such as %ProgramData%.
package secfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// MkdirAll creates dir (and parents) and restricts dir itself to the owner.
// An existing directory is left as it is: it may be shared with non-secret
// content (for example the current working directory).
func MkdirAll(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return restrictDir(dir)
}

// Write atomically writes data to path with owner-only permissions,
// creating the parent directory if needed.
func Write(path string, data []byte) error {
	if err := MkdirAll(filepath.Dir(path)); err != nil {
		return fmt.Errorf("creating directory for %s: %w", path, err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := restrictFile(tmpName); err != nil {
		tmp.Close()
		return fmt.Errorf("restricting %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Restrict tightens an existing file to owner-only access.
func Restrict(path string) error {
	return restrictFile(path)
}

// ReadOrCreateToken returns the hex token stored at path, generating and
// storing a new random token of nBytes bytes if the file does not exist.
// created reports whether a new token was generated.
func ReadOrCreateToken(path string, nBytes int) (token string, created bool, err error) {
	data, err := os.ReadFile(path)
	if err == nil {
		token = strings.TrimSpace(string(data))
		if token == "" {
			return "", false, fmt.Errorf("%s is empty", path)
		}
		return token, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}
	token, err = RandomHex(nBytes)
	if err != nil {
		return "", false, err
	}
	if err := Write(path, []byte(token+"\n")); err != nil {
		return "", false, err
	}
	return token, true, nil
}

// RandomHex returns n cryptographically random bytes, hex-encoded.
func RandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating random bytes: %w", err)
	}
	return hex.EncodeToString(b), nil
}
