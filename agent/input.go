package agent

// InputInjector handles sending keyboard and mouse events to the OS.
type InputInjector interface {
	// SendKey sends a keyboard event.
	SendKey(key string, down bool, modifiers Modifiers) error
	// SendMouse sends a mouse event.
	SendMouse(x, y int, button int, action string) error
	// SendScroll sends a scroll event.
	SendScroll(x, y, deltaX, deltaY int) error
	// Close releases resources.
	Close() error
}

// Modifiers holds keyboard modifier state for input events.
type Modifiers struct {
	Shift bool
	Ctrl  bool
	Alt   bool
	Meta  bool
}
