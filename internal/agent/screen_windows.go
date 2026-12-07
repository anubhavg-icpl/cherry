//go:build windows

// screen_windows.go: the Windows half of the screen server (screen.go has
// the why, the protocol with the agent and the password rules).
//
// Run on Windows Server 2025 in the AWS lab (2026-12-07): GDI capture,
// SendInput (pointer; keys incl. shifted ones), the console-session start
// and the firewall rule (remoteip = host only) worked. Untried there: UAC
// prompts, the lock screen, a resolution change, a second monitor. The
// portable parts (RFB, the password handshake, the helper protocol, key and
// button translation) are tested on Linux; no unit test runs these calls.
// docs/REMOTE-GUESTS.md has the status and limits.
//
// Starting (agent side, startScreenWindows): `cherry-agent screen -listen
// <ip:port>` in the console user's session (console_windows.go), its
// password written to its stdin, its stdout read for "ready" and "input".
//
// Capturing (helper side, winScreen.Capture): GDI. BitBlt from the screen DC
// into a memory DC holding a 32-bit top-down DIB section, so the pixels come
// out as B, G, R, 0 rows: exactly rfb.Frame, one copy. CAPTUREBLT includes
// layered windows (menus, tooltips). The pointer is not part of a screen DC,
// so it is drawn into the copy (DrawIconEx): without it an analyst driving the
// guest from a browser could not see where they are pointing. Only the primary
// monitor is captured and driven (SM_CXSCREEN): a cloud guest has one virtual
// display, and absolute SendInput coordinates map onto the primary.
//
// Driving (winScreen.Pointer / Key): SendInput, in the console user's session
// and at that user's integrity level. UIPI drops input aimed at windows of a
// higher integrity level, so a sample running elevated is watchable but not
// drivable unless the console user's token is elevated; the UAC secure
// desktop and the lock screen are neither captured nor driven (they belong
// to another desktop), and Ctrl+Alt+Del cannot be sent by SendInput.
package agent

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/rfb"
)

func init() {
	StartScreen = startScreenWindows
	newScreenBackend = newWinScreen
}

// === starting the helper (agent side) ===

type winScreenHelper struct {
	c      *consoleChild
	events chan string
	done   chan struct{} // closed by Stop: unblocks pump if nobody reads events any more
	once   sync.Once
}

func (h *winScreenHelper) PID() uint32           { return h.c.pid }
func (h *winScreenHelper) Events() <-chan string { return h.events }

// Stop ends the helper (console_windows.go stop); screen.go unhides its PID
// after it.
func (h *winScreenHelper) Stop() {
	h.once.Do(func() { close(h.done) })
	h.c.stop()
}

func startScreenWindows(spec ScreenSpec, hide func(pid uint32)) (ScreenHelper, error) {
	// spec.Listen is an ip:port the agent built from net.IP.String: no space or quote.
	c, err := startConsoleChild("screen -listen "+spec.Listen, true, hide)
	if err != nil {
		return nil, err
	}
	// The password goes in over the pipe, never the command line.
	if err := c.write([]byte(spec.Password + "\n")); err != nil {
		c.stop()
		return nil, fmt.Errorf("giving the screen server its password: %w", err)
	}
	h := &winScreenHelper{c: c, events: make(chan string, 16), done: make(chan struct{})}
	go h.pump()
	return h, nil
}

// pump turns the helper's output into Events and closes them when the helper
// exits (EOF: the agent holds no other copy of the pipe's write end).
func (h *winScreenHelper) pump() {
	defer close(h.events)
	defer h.c.out.Close()
	sc := bufio.NewScanner(h.c.out)
	sc.Buffer(make([]byte, 0, 4096), 4096) // a helper printing an endless line must not grow the agent
	for sc.Scan() {
		line := sc.Text()
		if line == "ready" { // never dropped; everything else is, when the agent falls behind
			select {
			case h.events <- line:
			case <-h.done:
				return
			}
			continue
		}
		select {
		case h.events <- line:
		default:
		}
	}
}

// === the firewall (installer side) ===

func netsh(args ...string) ([]byte, error) {
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "netsh.exe")
	return exec.Command(exe, args...).CombinedOutput()
}

// removeScreenFirewall deletes the rule; "no rules match" is not an error.
func removeScreenFirewall() {
	netsh("advfirewall", "firewall", "delete", "rule", "name="+screenRuleName)
}

// setScreenFirewall makes the rule exist exactly once for hostIP, or not at
// all (hostIP == ""): re-installing without -screen closes the port again.
func setScreenFirewall(hostIP string) error {
	removeScreenFirewall()
	if hostIP == "" {
		return nil
	}
	if out, err := netsh(screenFirewallRule(hostIP, config.ScreenPort)...); err != nil {
		return fmt.Errorf("netsh firewall rule for the screen port: %w: %s", err, out)
	}
	return nil
}

// === the helper: capture and input ===

var (
	gdi32                  = windows.NewLazySystemDLL("gdi32.dll")
	procGetDC              = user32.NewProc("GetDC")
	procReleaseDC          = user32.NewProc("ReleaseDC")
	procGetCursorInfo      = user32.NewProc("GetCursorInfo")
	procGetIconInfo        = user32.NewProc("GetIconInfo")
	procDrawIconEx         = user32.NewProc("DrawIconEx")
	procMapVirtualKeyW     = user32.NewProc("MapVirtualKeyW")
	procVkKeyScanW         = user32.NewProc("VkKeyScanW")
	procCreateCompatibleDC = gdi32.NewProc("CreateCompatibleDC")
	procCreateDIBSection   = gdi32.NewProc("CreateDIBSection")
	procSelectObject       = gdi32.NewProc("SelectObject")
	procBitBlt             = gdi32.NewProc("BitBlt")
	procDeleteObject       = gdi32.NewProc("DeleteObject")
	procDeleteDC           = gdi32.NewProc("DeleteDC")
)

const (
	srcCopy     = 0x00CC0020
	captureBlt  = 0x40000000 // include layered windows
	diNormal    = 0x0003
	cursorShown = 0x00000001

	inputKeyboard    = 1
	keyeventfExtend  = 0x0001
	keyeventfKeyUp   = 0x0002
	keyeventfUnicode = 0x0004
)

// bitmapInfoHeader is BITMAPINFOHEADER (40 bytes).
type bitmapInfoHeader struct {
	size          uint32
	width, height int32
	planes, bpp   uint16
	compression   uint32
	sizeImage     uint32
	xPPM, yPPM    int32
	clrUsed       uint32
	clrImportant  uint32
}

var _ = [1]struct{}{}[unsafe.Sizeof(bitmapInfoHeader{})-40]

// cursorInfo is CURSORINFO; iconInfo is ICONINFO. Go lays both out like C on
// 386 and amd64 (uintptr alignment), so unsafe.Sizeof gives the cbSize.
type cursorInfo struct {
	size   uint32
	flags  uint32
	cursor uintptr
	x, y   int32
}

type iconInfo struct {
	icon        int32
	hotX, hotY  uint32
	mask, color uintptr
}

// keybdInput and kbdInput are KEYBDINPUT and INPUT's keyboard arm, padded to
// the union's size (the mouse arm is the largest): 40 bytes on amd64, 28 on
// 386, the same as human_windows.go's input, checked the same way.
type keybdInput struct {
	vk, scan  uint16
	flags     uint32
	time      uint32
	extraInfo uintptr
}

type kbdInput struct {
	typ uint32
	ki  keybdInput
	_   [8]byte
}

var _ = [1]struct{}{}[unsafe.Sizeof(kbdInput{})-(3*unsafe.Sizeof(uintptr(0))+16)]

// winScreen is the screen server's capture and input on the console
// desktop. One value serves every client (rfb.Server serializes Capture;
// Pointer and Key take imu).
type winScreen struct {
	// capture state, owned by Capture
	w, h int
	dc   uintptr // memory DC with bmp selected
	bmp  uintptr
	old  uintptr
	bits unsafe.Pointer

	imu     sync.Mutex
	buttons uint8
	held    map[uint32]winKey // keysym -> exactly what was pressed, so its release matches
}

func newWinScreen() (rfb.FrameSource, rfb.InputSink, error) {
	procSetProcessDPIAware.Call() // real pixels: capture size, SendInput's and the cursor's coordinates agree
	if w, h := screenSize(); w == 0 || h == 0 {
		return nil, nil, errors.New("no screen (not on an interactive desktop)")
	}
	s := &winScreen{held: map[uint32]winKey{}}
	return s, s, nil
}

func screenSize() (w, h int) {
	cw, _, _ := procGetSystemMetrics.Call(smCXScreen)
	ch, _, _ := procGetSystemMetrics.Call(smCYScreen)
	return int(cw), int(ch)
}

// Capture grabs the primary monitor. A failure is returned, not fatal: the
// server keeps serving the last frame (a UAC prompt or the lock screen
// switches desktops and BitBlt fails until it is dismissed).
func (s *winScreen) Capture(reuse []byte) (rfb.Frame, error) {
	w, h := screenSize()
	if w == 0 || h == 0 {
		return rfb.Frame{}, errors.New("no screen")
	}
	if int64(w)*int64(h) > rfb.MaxPixels {
		return rfb.Frame{}, fmt.Errorf("a %dx%d screen is over the %d pixel limit", w, h, rfb.MaxPixels)
	}
	if w != s.w || h != s.h || s.dc == 0 {
		if err := s.resize(w, h); err != nil {
			return rfb.Frame{}, err
		}
	}
	sdc, _, _ := procGetDC.Call(0)
	if sdc == 0 {
		return rfb.Frame{}, errors.New("GetDC failed")
	}
	defer procReleaseDC.Call(0, sdc)
	r, _, e := procBitBlt.Call(s.dc, 0, 0, uintptr(w), uintptr(h), sdc, 0, 0, srcCopy|captureBlt)
	if r == 0 {
		return rfb.Frame{}, fmt.Errorf("BitBlt: %w", e)
	}
	s.drawCursor()
	n := 4 * w * h
	pix := reuse
	if cap(pix) < n {
		pix = make([]byte, n)
	}
	pix = pix[:n]
	copy(pix, unsafe.Slice((*byte)(s.bits), n))
	for i := 3; i < n; i += 4 {
		pix[i] = 0 // rfb.Frame: the fourth byte is zero; GDI leaves it undefined
	}
	return rfb.Frame{W: w, H: h, Pix: pix}, nil
}

// resize (re)creates the memory DC and DIB section for a w x h screen.
func (s *winScreen) resize(w, h int) error {
	s.release()
	sdc, _, _ := procGetDC.Call(0)
	if sdc == 0 {
		return errors.New("GetDC failed")
	}
	defer procReleaseDC.Call(0, sdc)
	dc, _, _ := procCreateCompatibleDC.Call(sdc)
	if dc == 0 {
		return errors.New("CreateCompatibleDC failed")
	}
	bi := bitmapInfoHeader{size: 40, width: int32(w), height: -int32(h), planes: 1, bpp: 32} // negative height: top-down rows
	var bits unsafe.Pointer
	bmp, _, e := procCreateDIBSection.Call(dc, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 || bits == nil {
		procDeleteDC.Call(dc)
		return fmt.Errorf("CreateDIBSection: %w", e)
	}
	old, _, _ := procSelectObject.Call(dc, bmp)
	s.w, s.h, s.dc, s.bmp, s.old, s.bits = w, h, dc, bmp, old, bits
	return nil
}

func (s *winScreen) release() {
	if s.dc != 0 {
		procSelectObject.Call(s.dc, s.old)
		procDeleteObject.Call(s.bmp)
		procDeleteDC.Call(s.dc)
	}
	s.w, s.h, s.dc, s.bmp, s.old, s.bits = 0, 0, 0, 0, 0, nil
}

// drawCursor paints the pointer into the captured copy, at its hotspot.
func (s *winScreen) drawCursor() {
	ci := cursorInfo{size: uint32(unsafe.Sizeof(cursorInfo{}))}
	if r, _, _ := procGetCursorInfo.Call(uintptr(unsafe.Pointer(&ci))); r == 0 || ci.flags&cursorShown == 0 {
		return
	}
	var ii iconInfo
	if r, _, _ := procGetIconInfo.Call(ci.cursor, uintptr(unsafe.Pointer(&ii))); r == 0 {
		return
	}
	// GetIconInfo hands over copies of the cursor's bitmaps: they are ours to free.
	defer func() {
		if ii.mask != 0 {
			procDeleteObject.Call(ii.mask)
		}
		if ii.color != 0 {
			procDeleteObject.Call(ii.color)
		}
	}()
	procDrawIconEx.Call(s.dc, uintptr(ci.x-int32(ii.hotX)), uintptr(ci.y-int32(ii.hotY)), ci.cursor, 0, 0, 0, 0, diNormal)
}

// Pointer moves the cursor to (x, y) of the captured screen and applies the
// change in buttons. Move and button edges go in ONE SendInput call: the
// system keeps a call's events together, so the human helper's own move can
// never land between the analyst's move and their click.
func (s *winScreen) Pointer(x, y int, buttons uint8) {
	w, h := screenSize()
	if w == 0 || h == 0 {
		return
	}
	s.imu.Lock()
	defer s.imu.Unlock()
	flags, wheel := buttonEdges(s.buttons, buttons)
	s.buttons = buttons
	// Absolute coordinates are 0..65535 over the primary screen
	// (human_windows.go MoveTo has the same mapping).
	nx := int32((x*65535 + (w-1)/2) / max(w-1, 1))
	ny := int32((y*65535 + (h-1)/2) / max(h-1, 1))
	evs := []mouseInput{{dx: nx, dy: ny, flags: mouseMove | mouseAbsolute | flags}}
	if wheel != 0 {
		evs = append(evs, mouseInput{mouseData: uint32(wheel), flags: mouseWheel})
	}
	sendMouse(evs...)
}

// Key presses or releases the key keysym stands for. A release repeats
// exactly what the press sent, whatever has been held since: the hotkey rule
// in keyFor depends on the modifiers held NOW, and a letter pressed as text
// must not be released as a virtual key.
func (s *winScreen) Key(sym uint32, down bool) {
	s.imu.Lock()
	defer s.imu.Unlock()
	if !down {
		if k, ok := s.held[sym]; ok {
			delete(s.held, sym)
			sendKey(k, false)
		}
		return
	}
	if _, ok := s.held[sym]; ok { // auto-repeat: the browser repeats keydown without a keyup
		sendKey(s.held[sym], true)
		return
	}
	command := false
	for held := range s.held {
		command = command || isCommandKey(held)
	}
	k, ok := keyFor(sym, command)
	if !ok {
		return
	}
	if command && k.vk == 0 && k.text[1] == 0 {
		// Punctuation under a modifier: the layout's own virtual key, if it has one.
		if r, _, _ := procVkKeyScanW.Call(uintptr(k.text[0])); int16(r) != -1 {
			k = winKey{vk: uint16(r & 0xff)}
		}
	}
	if len(s.held) >= 256 { // the rfb server bounds a client's held keys; this bounds the sum
		return
	}
	s.held[sym] = k
	sendKey(k, true)
}

// sendKey sends one key's press or release.
func sendKey(k winKey, down bool) {
	var evs []kbdInput
	up := uint32(0)
	if !down {
		up = keyeventfKeyUp
	}
	if k.vk != 0 {
		scan, _, _ := procMapVirtualKeyW.Call(uintptr(k.vk), 0) // MAPVK_VK_TO_VSC
		f := up
		if k.ext {
			f |= keyeventfExtend
		}
		evs = append(evs, kbdInput{typ: inputKeyboard, ki: keybdInput{vk: k.vk, scan: uint16(scan), flags: f}})
	} else {
		for _, u := range k.text {
			if u != 0 {
				evs = append(evs, kbdInput{typ: inputKeyboard, ki: keybdInput{scan: u, flags: keyeventfUnicode | up}})
			}
		}
	}
	if len(evs) > 0 {
		procSendInput.Call(uintptr(len(evs)), uintptr(unsafe.Pointer(&evs[0])), unsafe.Sizeof(evs[0]))
	}
}
