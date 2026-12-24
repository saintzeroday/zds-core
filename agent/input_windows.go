//go:build windows

package agent

import (
	"fmt"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var (
	user32Inp = syscall.NewLazyDLL("user32.dll")

	procSendInput         = user32Inp.NewProc("SendInput")
	procSetCursorPos      = user32Inp.NewProc("SetCursorPos")
	procGetSystemMetrics2 = user32Inp.NewProc("GetSystemMetrics")
)

const (
	inputMouse    = 0
	inputKeyboard = 1

	mouseeventfMove       = 0x0001
	mouseeventfLeftDown   = 0x0002
	mouseeventfLeftUp     = 0x0004
	mouseeventfRightDown  = 0x0008
	mouseeventfRightUp    = 0x0010
	mouseeventfMiddleDown = 0x0020
	mouseeventfMiddleUp   = 0x0040
	mouseeventfWheel      = 0x0800
	mouseeventfHWheel     = 0x1000
	mouseeventfAbsolute   = 0x8000

	keyeventfKeyUp   = 0x0002
	keyeventfUnicode = 0x0004

	wheelDelta = 120

	// Virtual key codes.
	vkBack    = 0x08
	vkTab     = 0x09
	vkReturn  = 0x0D
	vkShift   = 0x10
	vkControl = 0x11
	vkMenu    = 0x12 // Alt
	vkPause   = 0x13
	vkCapital = 0x14
	vkEscape  = 0x1B
	vkSpace   = 0x20
	vkPrior   = 0x21 // Page Up
	vkNext    = 0x22 // Page Down
	vkEnd     = 0x23
	vkHome    = 0x24
	vkLeft    = 0x25
	vkUp      = 0x26
	vkRight   = 0x27
	vkDown    = 0x28
	vkInsert  = 0x2D
	vkDelete  = 0x2E
	vkLWin    = 0x5B
	vkF1      = 0x70
	vkF2      = 0x71
	vkF3      = 0x72
	vkF4      = 0x73
	vkF5      = 0x74
	vkF6      = 0x75
	vkF7      = 0x76
	vkF8      = 0x77
	vkF9      = 0x78
	vkF10     = 0x79
	vkF11     = 0x7A
	vkF12     = 0x7B
)

// keyNameToVK maps key name strings to Windows virtual key codes.
var keyNameToVK = map[string]uint16{
	"backspace": vkBack,
	"tab":       vkTab,
	"enter":     vkReturn,
	"return":    vkReturn,
	"shift":     vkShift,
	"control":   vkControl,
	"ctrl":      vkControl,
	"alt":       vkMenu,
	"pause":     vkPause,
	"capslock":  vkCapital,
	"escape":    vkEscape,
	"esc":       vkEscape,
	"space":     vkSpace,
	"pageup":    vkPrior,
	"pagedown":  vkNext,
	"end":       vkEnd,
	"home":      vkHome,
	"left":      vkLeft,
	"up":        vkUp,
	"right":     vkRight,
	"down":      vkDown,
	"insert":    vkInsert,
	"delete":    vkDelete,
	"meta":      vkLWin,
	"win":       vkLWin,
	"f1":        vkF1,
	"f2":        vkF2,
	"f3":        vkF3,
	"f4":        vkF4,
	"f5":        vkF5,
	"f6":        vkF6,
	"f7":        vkF7,
	"f8":        vkF8,
	"f9":        vkF9,
	"f10":       vkF10,
	"f11":       vkF11,
	"f12":       vkF12,
}

// mouseInput represents the MOUSEINPUT structure for SendInput.
type mouseInput struct {
	dx        int32
	dy        int32
	mouseData uint32
	flags     uint32
	time      uint32
	extraInfo uintptr
}

// keyboardInput represents the KEYBDINPUT structure for SendInput.
type keyboardInput struct {
	vk        uint16
	scan      uint16
	flags     uint32
	time      uint32
	extraInfo uintptr
}

// inputUnion represents the INPUT structure for SendInput.
// The union is represented as a byte array large enough for the largest member.
type inputUnion struct {
	inputType uint32
	_         [4]byte // padding on 64-bit to align the union
	data      [40]byte
}

// Win32Injector uses the Windows SendInput API for input injection.
type Win32Injector struct{}

// NewInputInjector returns a Windows SendInput-based input injector.
func NewInputInjector() InputInjector {
	return &Win32Injector{}
}

func inputSize() uintptr {
	return unsafe.Sizeof(inputUnion{})
}

func sendKeyboardInput(vk uint16, scan uint16, flags uint32) error {
	var input inputUnion
	input.inputType = inputKeyboard

	ki := keyboardInput{
		vk:    vk,
		scan:  scan,
		flags: flags,
	}
	// Copy keyboardInput into the data union.
	*(*keyboardInput)(unsafe.Pointer(&input.data[0])) = ki

	r1, _, err := procSendInput.Call(
		1,
		uintptr(unsafe.Pointer(&input)),
		inputSize(),
	)
	if r1 == 0 {
		return fmt.Errorf("SendInput keyboard failed: %v", err)
	}
	return nil
}

func sendMouseInput(mi mouseInput) error {
	var input inputUnion
	input.inputType = inputMouse

	*(*mouseInput)(unsafe.Pointer(&input.data[0])) = mi

	r1, _, err := procSendInput.Call(
		1,
		uintptr(unsafe.Pointer(&input)),
		inputSize(),
	)
	if r1 == 0 {
		return fmt.Errorf("SendInput mouse failed: %v", err)
	}
	return nil
}

// SendKey sends a keyboard event. For named keys (Enter, F1, etc.) it uses
// virtual key codes. For single characters, it sends them as Unicode events.
func (w *Win32Injector) SendKey(key string, down bool, modifiers Modifiers) error {
	// Press modifier keys first (only on key-down).
	if down {
		if modifiers.Ctrl {
			if err := sendKeyboardInput(vkControl, 0, 0); err != nil {
				return err
			}
		}
		if modifiers.Shift {
			if err := sendKeyboardInput(vkShift, 0, 0); err != nil {
				return err
			}
		}
		if modifiers.Alt {
			if err := sendKeyboardInput(vkMenu, 0, 0); err != nil {
				return err
			}
		}
		if modifiers.Meta {
			if err := sendKeyboardInput(vkLWin, 0, 0); err != nil {
				return err
			}
		}
	}

	// Determine virtual key code or use Unicode input.
	lowerKey := strings.ToLower(key)
	if vk, ok := keyNameToVK[lowerKey]; ok {
		var flags uint32
		if !down {
			flags = keyeventfKeyUp
		}
		if err := sendKeyboardInput(vk, 0, flags); err != nil {
			return err
		}
	} else if len(key) == 1 {
		// Single ASCII character — use virtual key code directly.
		ch := key[0]
		var vk uint16
		switch {
		case ch >= 'a' && ch <= 'z':
			vk = uint16(ch - 'a' + 'A') // VK codes are uppercase
		case ch >= 'A' && ch <= 'Z':
			vk = uint16(ch)
		case ch >= '0' && ch <= '9':
			vk = uint16(ch)
		default:
			// For non-alphanumeric characters, use Unicode input.
			r := rune(ch)
			encoded := utf16.Encode([]rune{r})
			var flags uint32 = keyeventfUnicode
			if !down {
				flags |= keyeventfKeyUp
			}
			for _, u := range encoded {
				if err := sendKeyboardInput(0, u, flags); err != nil {
					return err
				}
			}
			goto releaseModifiers
		}
		var flags uint32
		if !down {
			flags = keyeventfKeyUp
		}
		if err := sendKeyboardInput(vk, 0, flags); err != nil {
			return err
		}
	} else {
		// Multi-byte string that's not a named key — send each rune as Unicode.
		runes := []rune(key)
		encoded := utf16.Encode(runes)
		var flags uint32 = keyeventfUnicode
		if !down {
			flags |= keyeventfKeyUp
		}
		for _, u := range encoded {
			if err := sendKeyboardInput(0, u, flags); err != nil {
				return err
			}
		}
	}

releaseModifiers:
	// Release modifier keys (only on key-up).
	if !down {
		if modifiers.Meta {
			if err := sendKeyboardInput(vkLWin, 0, keyeventfKeyUp); err != nil {
				return err
			}
		}
		if modifiers.Alt {
			if err := sendKeyboardInput(vkMenu, 0, keyeventfKeyUp); err != nil {
				return err
			}
		}
		if modifiers.Shift {
			if err := sendKeyboardInput(vkShift, 0, keyeventfKeyUp); err != nil {
				return err
			}
		}
		if modifiers.Ctrl {
			if err := sendKeyboardInput(vkControl, 0, keyeventfKeyUp); err != nil {
				return err
			}
		}
	}

	return nil
}

// SendMouse sends a mouse event. action can be "move", "down", "up", or "click".
// button: 0=left, 1=middle, 2=right.
func (w *Win32Injector) SendMouse(x, y int, button int, action string) error {
	// Move cursor to position.
	r1, _, err := procSetCursorPos.Call(uintptr(x), uintptr(y))
	if r1 == 0 {
		return fmt.Errorf("SetCursorPos failed: %v", err)
	}

	switch strings.ToLower(action) {
	case "move":
		return nil

	case "down":
		var flags uint32
		switch button {
		case 0:
			flags = mouseeventfLeftDown
		case 1:
			flags = mouseeventfMiddleDown
		case 2:
			flags = mouseeventfRightDown
		default:
			return fmt.Errorf("unknown button: %d", button)
		}
		return sendMouseInput(mouseInput{flags: flags})

	case "up":
		var flags uint32
		switch button {
		case 0:
			flags = mouseeventfLeftUp
		case 1:
			flags = mouseeventfMiddleUp
		case 2:
			flags = mouseeventfRightUp
		default:
			return fmt.Errorf("unknown button: %d", button)
		}
		return sendMouseInput(mouseInput{flags: flags})

	case "click":
		var downFlag, upFlag uint32
		switch button {
		case 0:
			downFlag = mouseeventfLeftDown
			upFlag = mouseeventfLeftUp
		case 1:
			downFlag = mouseeventfMiddleDown
			upFlag = mouseeventfMiddleUp
		case 2:
			downFlag = mouseeventfRightDown
			upFlag = mouseeventfRightUp
		default:
			return fmt.Errorf("unknown button: %d", button)
		}
		if err := sendMouseInput(mouseInput{flags: downFlag}); err != nil {
			return err
		}
		return sendMouseInput(mouseInput{flags: upFlag})

	default:
		return fmt.Errorf("unknown mouse action: %s", action)
	}
}

// SendScroll sends a scroll event at the given position.
// deltaY > 0 scrolls up, deltaY < 0 scrolls down.
// deltaX > 0 scrolls right, deltaX < 0 scrolls left.
func (w *Win32Injector) SendScroll(x, y, deltaX, deltaY int) error {
	// Move cursor to position first.
	r1, _, err := procSetCursorPos.Call(uintptr(x), uintptr(y))
	if r1 == 0 {
		return fmt.Errorf("SetCursorPos failed: %v", err)
	}

	// Vertical scroll.
	if deltaY != 0 {
		mi := mouseInput{
			flags:     mouseeventfWheel,
			mouseData: uint32(int32(deltaY) * wheelDelta),
		}
		if err := sendMouseInput(mi); err != nil {
			return err
		}
	}

	// Horizontal scroll.
	if deltaX != 0 {
		mi := mouseInput{
			flags:     mouseeventfHWheel,
			mouseData: uint32(int32(deltaX) * wheelDelta),
		}
		if err := sendMouseInput(mi); err != nil {
			return err
		}
	}

	return nil
}

// Close is a no-op for Win32Injector.
func (w *Win32Injector) Close() error {
	return nil
}
