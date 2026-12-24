//go:build linux

package agent

import (
	"fmt"
	"os/exec"
	"strings"
)

// XdotoolInjector uses xdotool to inject keyboard and mouse events on Linux.
type XdotoolInjector struct {
	display string
}

// NewInputInjector returns a Linux input injector using xdotool.
func NewInputInjector() InputInjector {
	return &XdotoolInjector{display: ":0"}
}

// SendKey sends a keyboard event via xdotool.
func (x *XdotoolInjector) SendKey(key string, down bool, modifiers Modifiers) error {
	action := "keyup"
	if down {
		action = "keydown"
	}

	args := []string{action}

	// Build modifier prefix for xdotool key spec.
	var mods []string
	if modifiers.Ctrl {
		mods = append(mods, "ctrl")
	}
	if modifiers.Shift {
		mods = append(mods, "shift")
	}
	if modifiers.Alt {
		mods = append(mods, "alt")
	}
	if modifiers.Meta {
		mods = append(mods, "super")
	}

	keySpec := key
	if len(mods) > 0 {
		keySpec = strings.Join(mods, "+") + "+" + key
	}
	args = append(args, keySpec)

	cmd := exec.Command("xdotool", args...)
	cmd.Env = append(cmd.Environ(), "DISPLAY="+x.display)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("xdotool %s failed: %s", action, strings.TrimSpace(string(out)))
	}
	return nil
}

// SendMouse sends a mouse event via xdotool.
func (x *XdotoolInjector) SendMouse(px, py int, button int, action string) error {
	// Move to position first.
	moveCmd := exec.Command("xdotool", "mousemove", fmt.Sprintf("%d", px), fmt.Sprintf("%d", py))
	moveCmd.Env = append(moveCmd.Environ(), "DISPLAY="+x.display)
	if out, err := moveCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("xdotool mousemove failed: %s", strings.TrimSpace(string(out)))
	}

	// Translate action to xdotool command.
	var args []string
	switch action {
	case "down":
		args = []string{"mousedown", fmt.Sprintf("%d", button)}
	case "up":
		args = []string{"mouseup", fmt.Sprintf("%d", button)}
	case "click":
		args = []string{"click", fmt.Sprintf("%d", button)}
	default:
		// Move-only, no click action needed.
		return nil
	}

	cmd := exec.Command("xdotool", args...)
	cmd.Env = append(cmd.Environ(), "DISPLAY="+x.display)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("xdotool %s failed: %s", action, strings.TrimSpace(string(out)))
	}
	return nil
}

// SendScroll sends a scroll event via xdotool.
func (x *XdotoolInjector) SendScroll(px, py, deltaX, deltaY int) error {
	// Move to position.
	moveCmd := exec.Command("xdotool", "mousemove", fmt.Sprintf("%d", px), fmt.Sprintf("%d", py))
	moveCmd.Env = append(moveCmd.Environ(), "DISPLAY="+x.display)
	if out, err := moveCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("xdotool mousemove failed: %s", strings.TrimSpace(string(out)))
	}

	// Vertical scroll: button 4 = up, button 5 = down.
	if deltaY != 0 {
		button := "5" // scroll down
		clicks := deltaY
		if deltaY < 0 {
			button = "4" // scroll up
			clicks = -deltaY
		}
		for range clicks {
			cmd := exec.Command("xdotool", "click", button)
			cmd.Env = append(cmd.Environ(), "DISPLAY="+x.display)
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("xdotool scroll failed: %s", strings.TrimSpace(string(out)))
			}
		}
	}

	// Horizontal scroll: button 6 = left, button 7 = right.
	if deltaX != 0 {
		button := "7" // scroll right
		clicks := deltaX
		if deltaX < 0 {
			button = "6" // scroll left
			clicks = -deltaX
		}
		for range clicks {
			cmd := exec.Command("xdotool", "click", button)
			cmd.Env = append(cmd.Environ(), "DISPLAY="+x.display)
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("xdotool scroll failed: %s", strings.TrimSpace(string(out)))
			}
		}
	}

	return nil
}

// Close releases resources. No-op for XdotoolInjector.
func (x *XdotoolInjector) Close() error {
	return nil
}
