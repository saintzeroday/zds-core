//go:build windows

package agent

import (
	"fmt"
	"os"
	"sync"
	"syscall"
	"unsafe"
)

var (
	kernel32Term = syscall.NewLazyDLL("kernel32.dll")

	procCreatePseudoConsole            = kernel32Term.NewProc("CreatePseudoConsole")
	procResizePseudoConsole            = kernel32Term.NewProc("ResizePseudoConsole")
	procClosePseudoConsole             = kernel32Term.NewProc("ClosePseudoConsole")
	procInitializeProcThreadAttrList   = kernel32Term.NewProc("InitializeProcThreadAttributeList")
	procUpdateProcThreadAttribute      = kernel32Term.NewProc("UpdateProcThreadAttribute")
	procDeleteProcThreadAttributeList  = kernel32Term.NewProc("DeleteProcThreadAttributeList")
	procCreateProcessW                 = kernel32Term.NewProc("CreateProcessW")
	procCloseHandleTerm                = kernel32Term.NewProc("CloseHandle")
	procTerminateProcess               = kernel32Term.NewProc("TerminateProcess")
)

const (
	_PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016
	_EXTENDED_STARTUPINFO_PRESENT        = 0x00080000
	_CREATE_UNICODE_ENVIRONMENT          = 0x00000400
)

// ptyHandle holds Windows ConPTY handles.
type ptyHandle struct {
	hPC     uintptr  // pseudo console handle (HPCON)
	pipeIn  *os.File // our write end -> ConPTY input
	pipeOut *os.File // our read end <- ConPTY output

	// ConPTY-side pipe ends we need to close after process creation.
	conInRead  *os.File
	conOutWrite *os.File

	hProcess syscall.Handle
	hThread  syscall.Handle

	attrList []byte // proc thread attribute list buffer
	mu       sync.Mutex
	closed   bool
}

type startupInfoExW struct {
	StartupInfo   syscall.StartupInfo
	AttributeList uintptr
}

type processInformation struct {
	Process   syscall.Handle
	Thread    syscall.Handle
	ProcessID uint32
	ThreadID  uint32
}

func packCoord(cols, rows int) uintptr {
	return uintptr(uint32(uint16(cols)) | uint32(uint16(rows))<<16)
}

// NewTerminalSession creates a terminal session backed by Windows ConPTY.
// Prefers PowerShell if available, falls back to cmd.exe.
func NewTerminalSession(cols, rows int) (*TerminalSession, error) {
	shell := "cmd.exe"
	if _, err := os.Stat(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`); err == nil {
		shell = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	}
	return &TerminalSession{
		shell: shell,
		cols:  cols,
		rows:  rows,
	}, nil
}

// Start creates a ConPTY pseudo console and launches the shell process.
func (t *TerminalSession) Start() error {
	t.pty.mu.Lock()
	defer t.pty.mu.Unlock()

	// Create pipe pair for ConPTY input: we write to pipeIn, ConPTY reads from conInRead.
	conInRead, pipeIn, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("creating input pipe: %w", err)
	}

	// Create pipe pair for ConPTY output: ConPTY writes to conOutWrite, we read from pipeOut.
	pipeOut, conOutWrite, err := os.Pipe()
	if err != nil {
		conInRead.Close()
		pipeIn.Close()
		return fmt.Errorf("creating output pipe: %w", err)
	}

	t.pty.pipeIn = pipeIn
	t.pty.pipeOut = pipeOut
	t.pty.conInRead = conInRead
	t.pty.conOutWrite = conOutWrite

	size := packCoord(t.cols, t.rows)

	// CreatePseudoConsole(COORD size, HANDLE hInput, HANDLE hOutput, DWORD dwFlags, HPCON* phPC)
	var hPC uintptr
	r1, _, _ := procCreatePseudoConsole.Call(
		size,
		uintptr(conInRead.Fd()),
		uintptr(conOutWrite.Fd()),
		0,
		uintptr(unsafe.Pointer(&hPC)),
	)
	// CreatePseudoConsole returns HRESULT; S_OK = 0.
	if int32(r1) < 0 {
		t.closePipes()
		return fmt.Errorf("CreatePseudoConsole failed with HRESULT 0x%08x", uint32(r1))
	}
	t.pty.hPC = hPC

	// Initialize proc thread attribute list.
	var attrListSize uintptr
	// First call to get required size.
	procInitializeProcThreadAttrList.Call(0, 1, 0, uintptr(unsafe.Pointer(&attrListSize)))

	attrList := make([]byte, attrListSize)
	t.pty.attrList = attrList
	attrListPtr := uintptr(unsafe.Pointer(&attrList[0]))

	r1, _, err2 := procInitializeProcThreadAttrList.Call(
		attrListPtr,
		1,
		0,
		uintptr(unsafe.Pointer(&attrListSize)),
	)
	if r1 == 0 {
		t.cleanupConPTY()
		return fmt.Errorf("InitializeProcThreadAttributeList: %w", err2)
	}

	// UpdateProcThreadAttribute to attach the pseudo console.
	r1, _, err2 = procUpdateProcThreadAttribute.Call(
		attrListPtr,
		0,
		_PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
		hPC,
		unsafe.Sizeof(hPC),
		0,
		0,
	)
	if r1 == 0 {
		procDeleteProcThreadAttributeList.Call(attrListPtr)
		t.cleanupConPTY()
		return fmt.Errorf("UpdateProcThreadAttribute: %w", err2)
	}

	// Build STARTUPINFOEXW.
	var si startupInfoExW
	si.StartupInfo.Cb = uint32(unsafe.Sizeof(si))
	si.AttributeList = attrListPtr

	// Convert shell path to UTF-16.
	cmdLine, err := syscall.UTF16PtrFromString(t.shell)
	if err != nil {
		procDeleteProcThreadAttributeList.Call(attrListPtr)
		t.cleanupConPTY()
		return fmt.Errorf("converting shell path: %w", err)
	}

	var pi processInformation

	r1, _, err2 = procCreateProcessW.Call(
		0,                        // lpApplicationName
		uintptr(unsafe.Pointer(cmdLine)), // lpCommandLine
		0,                        // lpProcessAttributes
		0,                        // lpThreadAttributes
		0,                        // bInheritHandles = FALSE
		_EXTENDED_STARTUPINFO_PRESENT, // dwCreationFlags
		0,                        // lpEnvironment
		0,                        // lpCurrentDirectory
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r1 == 0 {
		procDeleteProcThreadAttributeList.Call(attrListPtr)
		t.cleanupConPTY()
		return fmt.Errorf("CreateProcessW: %w", err2)
	}

	t.pty.hProcess = pi.Process
	t.pty.hThread = pi.Thread

	// Close the ConPTY-side pipe ends; ConPTY owns those handles now.
	conInRead.Close()
	conOutWrite.Close()
	t.pty.conInRead = nil
	t.pty.conOutWrite = nil

	return nil
}

// Read reads output from the ConPTY terminal.
func (t *TerminalSession) Read(buf []byte) (int, error) {
	t.pty.mu.Lock()
	out := t.pty.pipeOut
	t.pty.mu.Unlock()

	if out == nil {
		return 0, fmt.Errorf("terminal not started")
	}
	return out.Read(buf)
}

// Write sends input to the ConPTY terminal.
func (t *TerminalSession) Write(data []byte) (int, error) {
	t.pty.mu.Lock()
	in := t.pty.pipeIn
	t.pty.mu.Unlock()

	if in == nil {
		return 0, fmt.Errorf("terminal not started")
	}
	return in.Write(data)
}

// Resize changes the ConPTY dimensions.
func (t *TerminalSession) Resize(cols, rows int) error {
	t.pty.mu.Lock()
	defer t.pty.mu.Unlock()

	if t.pty.hPC == 0 {
		return fmt.Errorf("terminal not started")
	}

	size := packCoord(cols, rows)
	r1, _, _ := procResizePseudoConsole.Call(t.pty.hPC, size)
	if int32(r1) < 0 {
		return fmt.Errorf("ResizePseudoConsole failed with HRESULT 0x%08x", uint32(r1))
	}
	t.cols = cols
	t.rows = rows
	return nil
}

// Close terminates the process and cleans up all ConPTY resources.
func (t *TerminalSession) Close() error {
	t.pty.mu.Lock()
	defer t.pty.mu.Unlock()

	if t.pty.closed {
		return nil
	}
	t.pty.closed = true

	// Terminate the child process.
	if t.pty.hProcess != 0 {
		procTerminateProcess.Call(uintptr(t.pty.hProcess), 1)
		syscall.CloseHandle(t.pty.hProcess)
		t.pty.hProcess = 0
	}
	if t.pty.hThread != 0 {
		syscall.CloseHandle(t.pty.hThread)
		t.pty.hThread = 0
	}

	// Delete attribute list.
	if t.pty.attrList != nil {
		procDeleteProcThreadAttributeList.Call(uintptr(unsafe.Pointer(&t.pty.attrList[0])))
		t.pty.attrList = nil
	}

	// Close ConPTY.
	if t.pty.hPC != 0 {
		procClosePseudoConsole.Call(t.pty.hPC)
		t.pty.hPC = 0
	}

	t.closePipes()
	return nil
}

func (t *TerminalSession) closePipes() {
	if t.pty.pipeIn != nil {
		t.pty.pipeIn.Close()
		t.pty.pipeIn = nil
	}
	if t.pty.pipeOut != nil {
		t.pty.pipeOut.Close()
		t.pty.pipeOut = nil
	}
	if t.pty.conInRead != nil {
		t.pty.conInRead.Close()
		t.pty.conInRead = nil
	}
	if t.pty.conOutWrite != nil {
		t.pty.conOutWrite.Close()
		t.pty.conOutWrite = nil
	}
}

func (t *TerminalSession) cleanupConPTY() {
	if t.pty.hPC != 0 {
		procClosePseudoConsole.Call(t.pty.hPC)
		t.pty.hPC = 0
	}
	t.closePipes()
}
