//go:build darwin

package agent

import (
	"bytes"
	"fmt"
	"image"
	"image/jpeg"
	// Register PNG decoder since screencapture outputs PNG.
	_ "image/png"
	"os"
	"os/exec"
	"strings"
)

// DarwinCapture captures the screen using the macOS screencapture command.
type DarwinCapture struct {
	display int // display number, 0 = main
}

// NewScreenCapture returns a macOS screen capture implementation.
func NewScreenCapture() ScreenCapture {
	return &DarwinCapture{display: 0}
}

// Init verifies that screencapture is available and screen recording
// permission has been granted.
func (c *DarwinCapture) Init() error {
	// Verify screencapture exists (ships with every macOS).
	if _, err := exec.LookPath("screencapture"); err != nil {
		return fmt.Errorf("screencapture not found")
	}

	// Test capture to verify screen recording permission.
	// -x = silent (no shutter sound), -t png = PNG format.
	tmp, err := os.CreateTemp("", "zds-capture-test-*.png")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpPath)

	cmd := exec.Command("screencapture", "-x", "-t", "png", tmpPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("screen capture test failed (check screen recording permission): %s", strings.TrimSpace(string(out)))
	}

	// Verify the file has content (empty = permission denied).
	info, err := os.Stat(tmpPath)
	if err != nil || info.Size() == 0 {
		return fmt.Errorf("screen capture permission denied (grant in System Settings > Privacy > Screen Recording)")
	}

	return nil
}

// CaptureFrame captures a single frame as JPEG bytes.
// quality must be between 1 and 100.
func (c *DarwinCapture) CaptureFrame(quality int) ([]byte, error) {
	if quality < 1 || quality > 100 {
		return nil, fmt.Errorf("quality must be between 1 and 100, got %d", quality)
	}

	// Capture to temp file (screencapture doesn't support stdout).
	tmp, err := os.CreateTemp("", "zds-capture-*.png")
	if err != nil {
		return nil, fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpPath)

	// -x = silent, -t png = PNG format, -D <display> for multi-monitor.
	args := []string{"-x", "-t", "png"}
	if c.display > 0 {
		args = append(args, "-D", fmt.Sprintf("%d", c.display))
	}
	args = append(args, tmpPath)

	cmd := exec.Command("screencapture", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("screencapture failed: %s", strings.TrimSpace(string(out)))
	}

	// Read the PNG file.
	pngData, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, fmt.Errorf("reading capture file: %w", err)
	}
	if len(pngData) == 0 {
		return nil, fmt.Errorf("screencapture returned empty file")
	}

	// Decode PNG, re-encode as JPEG with requested quality.
	img, _, err := image.Decode(bytes.NewReader(pngData))
	if err != nil {
		return nil, fmt.Errorf("decoding png: %w", err)
	}

	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
		return nil, fmt.Errorf("encoding jpeg: %w", err)
	}

	return buf.Bytes(), nil
}

// Close releases resources. No-op for DarwinCapture.
func (c *DarwinCapture) Close() error {
	return nil
}
