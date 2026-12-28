//go:build darwin

package agent

import (
	"fmt"
	"os/exec"
	"strings"
)

// DarwinInjector injects keyboard and mouse events on macOS using
// osascript (built-in) for keyboard events and cliclick (optional)
// for mouse events. Falls back to osascript for mouse if cliclick
// is not installed.
type DarwinInjector struct {
	hasCLIClick bool
}

// NewInputInjector returns a macOS input injector.
func NewInputInjector() InputInjector {
	inj := &DarwinInjector{}
	if _, err := exec.LookPath("cliclick"); err == nil {
		inj.hasCLIClick = true
	}
	return inj
}

// SendKey sends a keyboard event via osascript (System Events).
// AppleScript does not support separate keydown/keyup for regular keys,
// so the full keystroke is sent on down=true and up events are ignored.
func (d *DarwinInjector) SendKey(key string, down bool, modifiers Modifiers) error {
	// AppleScript sends a full press, so only act on keydown.
	if !down {
		return nil
	}

	script := buildAppleScript(key, modifiers)
	cmd := exec.Command("osascript", "-e", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("osascript key failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// SendMouse sends a mouse event via cliclick (if available) or osascript.
// button: 0=left, 1=middle, 2=right.
// action: "click", "down", "up", "move".
func (d *DarwinInjector) SendMouse(x, y int, button int, action string) error {
	if d.hasCLIClick {
		return d.sendMouseCLIClick(x, y, button, action)
	}
	return d.sendMouseAppleScript(x, y, button, action)
}

// sendMouseCLIClick uses cliclick for mouse events.
func (d *DarwinInjector) sendMouseCLIClick(x, y int, button int, action string) error {
	coord := fmt.Sprintf("%d,%d", x, y)

	var args []string
	switch action {
	case "click":
		if button == 2 {
			args = []string{"rc:" + coord} // right-click
		} else {
			args = []string{"c:" + coord} // left/middle click
		}
	case "down":
		if button == 2 {
			// cliclick doesn't have right-mouse-down, use regular down.
			args = []string{"dd:" + coord}
		} else {
			args = []string{"dd:" + coord}
		}
	case "up":
		args = []string{"du:" + coord}
	case "move":
		args = []string{"m:" + coord}
	default:
		args = []string{"m:" + coord}
	}

	cmd := exec.Command("cliclick", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("cliclick %s failed: %s", action, strings.TrimSpace(string(out)))
	}
	return nil
}

// sendMouseAppleScript uses osascript as a fallback for mouse events.
func (d *DarwinInjector) sendMouseAppleScript(x, y int, button int, action string) error {
	switch action {
	case "click":
		script := fmt.Sprintf(
			`tell application "System Events" to click at {%d, %d}`, x, y)
		cmd := exec.Command("osascript", "-e", script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("osascript click failed: %s", strings.TrimSpace(string(out)))
		}
	case "move":
		// AppleScript cannot reliably move the mouse without clicking.
		// This is a known limitation of the osascript fallback.
		return nil
	case "down", "up":
		// AppleScript System Events does not support separate mouse
		// down/up. Fall back to a full click on "down" and ignore "up".
		if action == "up" {
			return nil
		}
		script := fmt.Sprintf(
			`tell application "System Events" to click at {%d, %d}`, x, y)
		cmd := exec.Command("osascript", "-e", script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("osascript mouse down failed: %s", strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// SendScroll sends a scroll event. Uses cliclick if available, otherwise
// uses osascript with JavaScript for Automation (JXA) to generate scroll
// wheel events via CoreGraphics.
func (d *DarwinInjector) SendScroll(x, y, deltaX, deltaY int) error {
	// Move mouse to position first if cliclick is available.
	if d.hasCLIClick {
		coord := fmt.Sprintf("%d,%d", x, y)
		moveCmd := exec.Command("cliclick", "m:"+coord)
		if out, err := moveCmd.CombinedOutput(); err != nil {
			return fmt.Errorf("cliclick move failed: %s", strings.TrimSpace(string(out)))
		}
	}

	// Use JXA (JavaScript for Automation) to create CGEvents for scrolling.
	// This works without cliclick and without CGo.
	if deltaY != 0 || deltaX != 0 {
		script := fmt.Sprintf(
			`ObjC.import('CoreGraphics');`+
				`var e = $.CGEventCreateScrollWheelEvent(null, 0, 2, %d, %d);`+
				`$.CGEventPost(0, e);`,
			deltaY, deltaX)
		cmd := exec.Command("osascript", "-l", "JavaScript", "-e", script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("osascript scroll failed: %s", strings.TrimSpace(string(out)))
		}
	}

	return nil
}

// Close releases resources. No-op for DarwinInjector.
func (d *DarwinInjector) Close() error {
	return nil
}

// buildAppleScript constructs an osascript command for a keystroke.
func buildAppleScript(key string, mods Modifiers) string {
	var modList []string
	if mods.Ctrl {
		modList = append(modList, "control down")
	}
	if mods.Shift {
		modList = append(modList, "shift down")
	}
	if mods.Alt {
		modList = append(modList, "option down")
	}
	if mods.Meta {
		modList = append(modList, "command down")
	}

	modString := ""
	if len(modList) > 0 {
		modString = " using {" + strings.Join(modList, ", ") + "}"
	}

	// Check for special keys that need key code instead of keystroke.
	if code, ok := macKeyCodeMap[strings.ToLower(key)]; ok {
		return fmt.Sprintf(`tell application "System Events" to key code %d%s`, code, modString)
	}

	// Regular character keystroke: escape backslashes before double quotes so
	// crafted values cannot break out of the AppleScript string literal.
	escaped := strings.ReplaceAll(key, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return fmt.Sprintf(`tell application "System Events" to keystroke "%s"%s`, escaped, modString)
}

// macKeyCodeMap maps key names to macOS virtual key codes.
var macKeyCodeMap = map[string]int{
	"return": 36, "enter": 36,
	"tab":    48,
	"space":  49,
	"delete": 51, "backspace": 51,
	"escape": 53, "esc": 53,
	"f1": 122, "f2": 120, "f3": 99, "f4": 118,
	"f5": 96, "f6": 97, "f7": 98, "f8": 100,
	"f9": 101, "f10": 109, "f11": 103, "f12": 111,
	"home": 115, "end": 119,
	"pageup": 116, "pagedown": 121,
	"up": 126, "arrowup": 126,
	"down": 125, "arrowdown": 125,
	"left": 123, "arrowleft": 123,
	"right": 124, "arrowright": 124,
	"forwarddelete": 117,
}
