//go:build windows

package agent

import (
	"fmt"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// toolhelpProcessReader enumerates processes via the Win32 Toolhelp32 snapshot
// API. PID and image name come straight from the snapshot and are always
// available; the owning user and full image path are resolved per process and
// left blank when the OS denies access (normal for protected/system processes
// running as a more privileged account than the agent).
type toolhelpProcessReader struct{}

func defaultProcessReader() ProcessReader {
	return &toolhelpProcessReader{}
}

// ReadProcesses enumerates running processes using CreateToolhelp32Snapshot.
func (r *toolhelpProcessReader) ReadProcesses() ([]ProcessInfo, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("process snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))

	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, fmt.Errorf("process32first: %w", err)
	}

	var procs []ProcessInfo
	for {
		// The snapshot fields (PID, name) stand on their own; the per-process
		// enrichment below is best-effort, so one locked-down process never
		// fails the whole scan.
		user, path := processDetails(entry.ProcessID)
		procs = append(procs, ProcessInfo{
			PID:     strconv.FormatUint(uint64(entry.ProcessID), 10),
			Name:    windows.UTF16ToString(entry.ExeFile[:]),
			User:    user,
			CmdLine: path,
		})

		if err := windows.Process32Next(snap, &entry); err != nil {
			break // ERROR_NO_MORE_FILES terminates the walk
		}
	}
	return procs, nil
}

// processDetails resolves the owning user (DOMAIN\name) and full image path for a
// PID. It opens the process with the least privilege that still works
// (PROCESS_QUERY_LIMITED_INFORMATION) and returns empty strings for any field
// the OS refuses, so the caller keeps the snapshot's PID/name regardless.
//
// CmdLine here is the executable's full path, not the argument vector: reading a
// process's command-line arguments on Windows requires walking another process's
// PEB, which is brittle across OS versions and blocked for protected processes.
// The image path is the reliable, defensible attribution for an EDR agent.
func processDetails(pid uint32) (user, imagePath string) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", ""
	}
	defer windows.CloseHandle(h)

	// Full image path (best-effort).
	buf := make([]uint16, windows.MAX_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err == nil {
		imagePath = windows.UTF16ToString(buf[:size])
	}

	// Owning user via the process token (best-effort).
	var token windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token); err == nil {
		defer token.Close()
		if tu, err := token.GetTokenUser(); err == nil {
			if account, domain, _, err := tu.User.Sid.LookupAccount(""); err == nil {
				if domain != "" {
					user = domain + "\\" + account
				} else {
					user = account
				}
			}
		}
	}

	return user, imagePath
}
