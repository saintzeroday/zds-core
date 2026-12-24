//go:build windows

package agent

import (
	"bytes"
	"fmt"
	"image"
	"image/jpeg"
	"syscall"
	"unsafe"
)

var (
	user32Cap = syscall.NewLazyDLL("user32.dll")
	gdi32Cap  = syscall.NewLazyDLL("gdi32.dll")

	procGetDC              = user32Cap.NewProc("GetDC")
	procReleaseDC          = user32Cap.NewProc("ReleaseDC")
	procGetSystemMetricsCap = user32Cap.NewProc("GetSystemMetrics")

	procCreateCompatibleDC     = gdi32Cap.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap = gdi32Cap.NewProc("CreateCompatibleBitmap")
	procSelectObject           = gdi32Cap.NewProc("SelectObject")
	procBitBlt                 = gdi32Cap.NewProc("BitBlt")
	procDeleteDC               = gdi32Cap.NewProc("DeleteDC")
	procDeleteObject           = gdi32Cap.NewProc("DeleteObject")
	procGetDIBits              = gdi32Cap.NewProc("GetDIBits")
)

const (
	smCXScreen     = 0
	smCYScreen     = 1
	srccopy        = 0x00CC0020
	biRGB          = 0
	dibRGBColors   = 0
)

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

type bitmapInfo struct {
	Header bitmapInfoHeader
	Colors [1]uint32
}

// GDICapture uses the Windows GDI BitBlt API for screen capture.
type GDICapture struct {
	width  int
	height int
}

// NewScreenCapture returns a Windows GDI-based screen capture implementation.
func NewScreenCapture() ScreenCapture {
	return &GDICapture{}
}

// Init retrieves the primary screen dimensions.
func (c *GDICapture) Init() error {
	w, _, _ := procGetSystemMetricsCap.Call(smCXScreen)
	h, _, _ := procGetSystemMetricsCap.Call(smCYScreen)

	if w == 0 || h == 0 {
		return fmt.Errorf("failed to get screen dimensions")
	}

	c.width = int(w)
	c.height = int(h)
	return nil
}

// CaptureFrame captures the entire primary screen as a JPEG-encoded byte slice.
// quality should be 1-100.
func (c *GDICapture) CaptureFrame(quality int) ([]byte, error) {
	if c.width == 0 || c.height == 0 {
		return nil, fmt.Errorf("capture not initialized")
	}

	if quality < 1 {
		quality = 1
	} else if quality > 100 {
		quality = 100
	}

	// Get the screen device context.
	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		return nil, fmt.Errorf("GetDC failed")
	}
	defer procReleaseDC.Call(0, screenDC)

	// Create a compatible memory DC.
	memDC, _, _ := procCreateCompatibleDC.Call(screenDC)
	if memDC == 0 {
		return nil, fmt.Errorf("CreateCompatibleDC failed")
	}
	defer procDeleteDC.Call(memDC)

	// Create a compatible bitmap.
	hBitmap, _, _ := procCreateCompatibleBitmap.Call(screenDC, uintptr(c.width), uintptr(c.height))
	if hBitmap == 0 {
		return nil, fmt.Errorf("CreateCompatibleBitmap failed")
	}
	defer procDeleteObject.Call(hBitmap)

	// Select the bitmap into the memory DC.
	old, _, _ := procSelectObject.Call(memDC, hBitmap)
	if old == 0 {
		return nil, fmt.Errorf("SelectObject failed")
	}

	// BitBlt: copy screen DC to memory DC.
	r1, _, _ := procBitBlt.Call(
		memDC,
		0, 0,
		uintptr(c.width), uintptr(c.height),
		screenDC,
		0, 0,
		srccopy,
	)
	if r1 == 0 {
		return nil, fmt.Errorf("BitBlt failed")
	}

	// Prepare BITMAPINFO for GetDIBits.
	var bi bitmapInfo
	bi.Header.Size = uint32(unsafe.Sizeof(bi.Header))
	bi.Header.Width = int32(c.width)
	bi.Header.Height = -int32(c.height) // negative = top-down DIB
	bi.Header.Planes = 1
	bi.Header.BitCount = 32
	bi.Header.Compression = biRGB

	// Allocate buffer for pixel data (BGRA, 4 bytes per pixel).
	stride := c.width * 4
	pixelData := make([]byte, stride*c.height)

	// GetDIBits: extract pixel data from the bitmap.
	r1, _, _ = procGetDIBits.Call(
		memDC,
		hBitmap,
		0,
		uintptr(c.height),
		uintptr(unsafe.Pointer(&pixelData[0])),
		uintptr(unsafe.Pointer(&bi)),
		dibRGBColors,
	)
	if r1 == 0 {
		return nil, fmt.Errorf("GetDIBits failed")
	}

	// Convert BGRA to RGBA for Go's image.RGBA.
	// With negative height the data is already top-down, so no vertical flip needed.
	img := image.NewRGBA(image.Rect(0, 0, c.width, c.height))
	for y := 0; y < c.height; y++ {
		srcOff := y * stride
		dstOff := y * img.Stride
		for x := 0; x < c.width; x++ {
			b := pixelData[srcOff+x*4]
			g := pixelData[srcOff+x*4+1]
			r := pixelData[srcOff+x*4+2]
			a := pixelData[srcOff+x*4+3]
			img.Pix[dstOff+x*4] = r
			img.Pix[dstOff+x*4+1] = g
			img.Pix[dstOff+x*4+2] = b
			img.Pix[dstOff+x*4+3] = a
		}
	}

	// JPEG encode.
	var buf bytes.Buffer
	err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality})
	if err != nil {
		return nil, fmt.Errorf("jpeg encode: %w", err)
	}

	return buf.Bytes(), nil
}

// Close is a no-op; all GDI resources are created and destroyed per frame.
func (c *GDICapture) Close() error {
	return nil
}
