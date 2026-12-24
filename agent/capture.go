package agent

// ScreenCapture defines the interface for platform-specific screen capture.
type ScreenCapture interface {
	// Init initializes the capture system.
	Init() error
	// CaptureFrame captures a single frame as JPEG bytes.
	// quality: 1-100
	CaptureFrame(quality int) ([]byte, error)
	// Close releases resources.
	Close() error
}
