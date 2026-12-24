//go:build linux

package agent

import (
	"bytes"
	"fmt"
	"image"
	"image/jpeg"
	"os/exec"
	"strings"
)

// X11Capture captures the screen via X11 tools (xwd + convert).
// Returns an error on headless servers without an X display.
type X11Capture struct {
	display string
}

// NewScreenCapture returns a Linux screen capture implementation.
func NewScreenCapture() ScreenCapture {
	return &X11Capture{display: ":0"}
}

// Init checks that an X11 display is available and required tools exist.
func (c *X11Capture) Init() error {
	// Check for xdpyinfo to verify X11 is running.
	cmd := exec.Command("xdpyinfo", "-display", c.display)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("x11 display %s not available: %s", c.display, strings.TrimSpace(string(out)))
	}

	// Verify xwd is available.
	if _, err := exec.LookPath("xwd"); err != nil {
		return fmt.Errorf("xwd not found in PATH")
	}

	return nil
}

// CaptureFrame captures the root window as JPEG bytes.
// quality must be between 1 and 100.
func (c *X11Capture) CaptureFrame(quality int) ([]byte, error) {
	if quality < 1 || quality > 100 {
		return nil, fmt.Errorf("quality must be between 1 and 100, got %d", quality)
	}

	// Capture root window via xwd, pipe to ImageMagick convert for PPM output.
	// We use PPM because Go's image package can decode it natively via image.Decode
	// after registering, but it's simpler to use convert to output JPEG directly.
	cmd := exec.Command("import", "-window", "root", "-display", c.display,
		"-quality", fmt.Sprintf("%d", quality), "jpeg:-")

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("screen capture failed: %s", strings.TrimSpace(stderr.String()))
	}

	data := stdout.Bytes()
	if len(data) == 0 {
		return nil, fmt.Errorf("screen capture returned empty data")
	}

	return data, nil
}

// CaptureFrameNative captures the screen using xwd and converts to JPEG
// using Go's image/jpeg package instead of ImageMagick. This is a fallback
// when ImageMagick is not installed.
func (c *X11Capture) CaptureFrameNative(quality int) ([]byte, error) {
	if quality < 1 || quality > 100 {
		return nil, fmt.Errorf("quality must be between 1 and 100, got %d", quality)
	}

	// Use xwd to capture in XWD format, then convert via Go.
	cmd := exec.Command("xwd", "-root", "-display", c.display, "-silent")
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("xwd capture failed: %s", strings.TrimSpace(stderr.String()))
	}

	// Decode the image (requires appropriate decoder to be registered).
	img, _, err := image.Decode(&stdout)
	if err != nil {
		return nil, fmt.Errorf("decoding captured image: %w", err)
	}

	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
		return nil, fmt.Errorf("encoding jpeg: %w", err)
	}

	return buf.Bytes(), nil
}

// Close releases resources. No-op for X11Capture.
func (c *X11Capture) Close() error {
	return nil
}
