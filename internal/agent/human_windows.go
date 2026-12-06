//go:build windows

// human_windows.go: the simulated user's Win32 half (human.go has the why,
// the motion model and the button rules).
//
// Starting (agent side, startHumanWindows): the agent is a SYSTEM service
// in session 0, which has no access to the user's desktop. Like
// explorerAsConsoleUser (openurl_windows.go) it takes the console user's
// token and runs `cherry-agent human` with CreateProcessAsUser on
// winsta0\default, CREATE_NO_WINDOW (the agent is a console binary: no
// console window may pop up on the analyst's screen) and CREATE_SUSPENDED:
// the PID is hidden from every collector BEFORE the helper runs. Its stdin
// is the read end of a pipe whose write end only the agent holds (the
// handle list makes that one handle the only one inherited): closing it,
// or the agent dying, is the helper's EOF and it exits.
//
// Acting (helper side, winActor): cursor moves are SendInput absolute moves
// (real input: they update GetLastInputInfo, which SetCursorPos does not),
// snapped with SetCursorPos when the normalized coordinates round to a
// neighbouring pixel. Buttons are read with WM_GETTEXT and clicked with
// BM_CLICK, both through SendMessageTimeout (SMTO_ABORTIFHUNG): a hung or
// hostile sample window must never block the helper past its lifetime.
package agent

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func init() {
	StartHuman = startHumanWindows
	newHumanActor = newWinActor
}

// === starting the helper (agent side) ===

type winHuman struct {
	pid   uint32
	proc  windows.Handle
	pipeW windows.Handle // closing it is the helper's EOF
	once  sync.Once
}

func (h *winHuman) PID() uint32 { return h.pid }

// Stop closes the pipe (the helper exits by itself, within a tick), then
// waits; a helper that has not exited after 3 s is terminated. The process
// handle is closed LAST: until then its PID cannot be reused (human.go
// stopHuman unhides it after Stop).
func (h *winHuman) Stop() {
	h.once.Do(func() {
		windows.CloseHandle(h.pipeW)
		if ev, _ := windows.WaitForSingleObject(h.proc, 3000); ev != windows.WAIT_OBJECT_0 {
			windows.TerminateProcess(h.proc, 1)
			windows.WaitForSingleObject(h.proc, 2000)
		}
		windows.CloseHandle(h.proc)
	})
}

func startHumanWindows(dir string, maxLife time.Duration, hide func(pid uint32)) (HumanHelper, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// The user's token, as explorerAsConsoleUser takes it. Without one the
	// agent runs by hand: fine in a user session, pointless in session 0
	// (no interactive desktop to move a cursor on).
	var tok windows.Token
	if err := windows.WTSQueryUserToken(windows.WTSGetActiveConsoleSessionId(), &tok); err != nil {
		var sid uint32
		if windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sid) != nil || sid == 0 {
			return nil, fmt.Errorf("no console user: %w", err)
		}
		tok = 0
	} else {
		defer tok.Close()
	}
	var env *uint16
	if tok != 0 {
		if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
			return nil, err
		}
		defer windows.DestroyEnvironmentBlock(env)
	}
	// Paths hold no '"' (not a legal Windows file-name character).
	cmdline, err := windows.UTF16PtrFromString(fmt.Sprintf(`"%s" human -for %s -dir "%s"`, exe, maxLife, dir))
	if err != nil {
		return nil, err
	}
	var pipeR, pipeW windows.Handle
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	if err := windows.CreatePipe(&pipeR, &pipeW, &sa, 0); err != nil {
		return nil, err
	}
	defer windows.CloseHandle(pipeR) // the child has its own copy
	ok := false
	defer func() {
		if !ok {
			windows.CloseHandle(pipeW)
		}
	}()
	if err := windows.SetHandleInformation(pipeW, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		return nil, err
	}
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, err
	}
	defer attrs.Delete()
	inherit := []windows.Handle{pipeR}
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&inherit[0]), unsafe.Sizeof(inherit[0])); err != nil {
		return nil, err
	}
	desktop, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop = desktop
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput = pipeR
	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT |
		windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW)
	var pi windows.ProcessInformation
	if tok != 0 {
		err = windows.CreateProcessAsUser(tok, nil, cmdline, nil, nil, true, flags, env, nil, &si.StartupInfo, &pi)
	} else {
		err = windows.CreateProcess(nil, cmdline, nil, nil, true, flags, nil, nil, &si.StartupInfo, &pi)
	}
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(pi.Thread)
	hide(pi.ProcessId)
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		return nil, err
	}
	ok = true
	return &winHuman{pid: pi.ProcessId, proc: pi.Process, pipeW: pipeW}, nil
}

// === acting (helper side) ===

var (
	user32                  = windows.NewLazySystemDLL("user32.dll")
	procSetCursorPos        = user32.NewProc("SetCursorPos")
	procGetCursorPos        = user32.NewProc("GetCursorPos")
	procSendInput           = user32.NewProc("SendInput")
	procGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
	procSendMessageTimeoutW = user32.NewProc("SendMessageTimeoutW")
	procIsWindowEnabled     = user32.NewProc("IsWindowEnabled")
	procWindowFromPoint     = user32.NewProc("WindowFromPoint")
	procGetAncestor         = user32.NewProc("GetAncestor")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procSetProcessDPIAware  = user32.NewProc("SetProcessDPIAware")
)

const (
	smCXScreen = 0
	smCYScreen = 1

	inputMouse          = 0
	mouseeventfMove     = 0x0001
	mouseeventfLeftDown = 0x0002
	mouseeventfLeftUp   = 0x0004
	mouseeventfWheel    = 0x0800
	mouseeventfAbsolute = 0x8000
	wheelDelta          = 120

	wmGetText       = 0x000D
	bmClick         = 0x00F5
	smtoAbortIfHung = 0x0002
	gaRoot          = 2
)

// mouseInput and input are MOUSEINPUT and INPUT (the mouse arm of its
// union, the largest one). INPUT is 28 bytes on 386 and 40 on amd64/arm64:
// 3*pointer + 16; the array below fails to compile if Go lays it out
// differently.
type mouseInput struct {
	dx, dy    int32
	mouseData uint32
	flags     uint32
	time      uint32
	extraInfo uintptr
}

type input struct {
	typ uint32
	mi  mouseInput
}

var _ = [1]struct{}{}[unsafe.Sizeof(input{})-(3*unsafe.Sizeof(uintptr(0))+16)]

type winActor struct {
	dir  string
	w, h int
	self uint32
}

func newWinActor(dir string) (humanActor, error) {
	procSetProcessDPIAware.Call() // real pixels, so SendInput's and GetCursorPos's coordinates agree
	w, _, _ := procGetSystemMetrics.Call(smCXScreen)
	h, _, _ := procGetSystemMetrics.Call(smCYScreen)
	if w == 0 || h == 0 {
		return nil, errors.New("human: no screen (not on an interactive desktop)")
	}
	return &winActor{dir: dir, w: int(w), h: int(h), self: windows.GetCurrentProcessId()}, nil
}

func (a *winActor) Screen() (int, int) { return a.w, a.h }

func (a *winActor) Cursor() (int, int) {
	var p struct{ X, Y int32 }
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&p)))
	return int(p.X), int(p.Y)
}

func sendMouse(in ...mouseInput) bool {
	if len(in) == 0 {
		return true
	}
	buf := make([]input, len(in))
	for i, m := range in {
		buf[i] = input{typ: inputMouse, mi: m}
	}
	n, _, _ := procSendInput.Call(uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])), unsafe.Sizeof(buf[0]))
	return int(n) == len(buf)
}

func (a *winActor) MoveTo(x, y int) {
	// Absolute coordinates are 0..65535 over the primary screen.
	nx := int32((x*65535 + (a.w-1)/2) / max(a.w-1, 1))
	ny := int32((y*65535 + (a.h-1)/2) / max(a.h-1, 1))
	sent := sendMouse(mouseInput{dx: nx, dy: ny, flags: mouseeventfMove | mouseeventfAbsolute})
	if cx, cy := a.Cursor(); !sent || cx != x || cy != y {
		procSetCursorPos.Call(uintptr(int32(x)), uintptr(int32(y)))
	}
}

func (a *winActor) Scroll(notches int) {
	for range abs(notches) {
		d := int32(wheelDelta)
		if notches < 0 {
			d = -d
		}
		sendMouse(mouseInput{mouseData: uint32(d), flags: mouseeventfWheel})
		time.Sleep(time.Duration(60+time.Now().UnixNano()%90) * time.Millisecond)
	}
}

// ClickDesktop clicks only when the window under the cursor is the shell's
// desktop (Progman / WorkerW): a click elsewhere could land on a sample's
// "Cancel" or close button.
func (a *winActor) ClickDesktop() {
	x, y := a.Cursor()
	hw := windowFromPoint(int32(x), int32(y))
	if hw == 0 {
		return
	}
	root, _, _ := procGetAncestor.Call(uintptr(hw), gaRoot)
	if c := className(windows.HWND(root)); c != "Progman" && c != "WorkerW" {
		return
	}
	sendMouse(mouseInput{flags: mouseeventfLeftDown})
	time.Sleep(time.Duration(50+time.Now().UnixNano()%70) * time.Millisecond)
	sendMouse(mouseInput{flags: mouseeventfLeftUp})
}

// windowFromPoint calls WindowFromPoint, which takes a POINT by value: one
// 8-byte register on 64-bit Windows, two 4-byte stack slots on 386.
func windowFromPoint(x, y int32) windows.HWND {
	var r uintptr
	if unsafe.Sizeof(uintptr(0)) == 8 {
		r, _, _ = procWindowFromPoint.Call(uintptr(uint32(x)) | uintptr(uint64(uint32(y))<<32))
	} else {
		r, _, _ = procWindowFromPoint.Call(uintptr(uint32(x)), uintptr(uint32(y)))
	}
	return windows.HWND(r)
}

// ClickDialogButtons clicks, in each visible top-level window that is a
// dialog (#32770) or belongs to the sample's process tree, the first
// enabled button whose caption confirms (confirmCaption). One per window
// per scan: the next scan sees what the click opened.
func (a *winActor) ClickDialogButtons() int {
	tree := a.sampleTree()
	n := 0
	for _, top := range enumWindows(0) {
		if !windows.IsWindowVisible(top) {
			continue
		}
		var pid uint32
		windows.GetWindowThreadProcessId(top, &pid)
		if pid == a.self || (className(top) != "#32770" && !tree(pid)) {
			continue
		}
		for _, c := range enumWindows(top) {
			if !strings.EqualFold(className(c), "Button") || !windows.IsWindowVisible(c) {
				continue
			}
			if en, _, _ := procIsWindowEnabled.Call(uintptr(c)); en == 0 {
				continue
			}
			if !confirmCaption(windowText(c)) {
				continue
			}
			procSetForegroundWindow.Call(uintptr(top)) // BM_CLICK can fail on an inactive dialog
			var res uintptr
			procSendMessageTimeoutW.Call(uintptr(c), bmClick, 0, 0, smtoAbortIfHung, 1000, uintptr(unsafe.Pointer(&res)))
			n++
			break
		}
	}
	return n
}

// sampleTree returns whether a PID is in the sample's tree: its image, or
// an ancestor's (by the parent PIDs of one Toolhelp snapshot, at most 16
// up), is in the sample folder.
func (a *winActor) sampleTree() func(pid uint32) bool {
	parent := map[uint32]uint32{}
	if snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0); err == nil {
		e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
		for err := windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
			parent[e.ProcessID] = e.ParentProcessID
		}
		windows.CloseHandle(snap)
	}
	memo := map[uint32]bool{}
	return func(pid uint32) bool {
		if a.dir == "" {
			return false
		}
		seen := map[uint32]bool{}
		for i := 0; i < 16 && pid != 0 && !seen[pid]; i++ {
			seen[pid] = true
			in, ok := memo[pid]
			if !ok {
				in = underDir(imagePath(pid), a.dir)
				memo[pid] = in
			}
			if in {
				return true
			}
			pid = parent[pid]
		}
		return false
	}
}

func imagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func className(hw windows.HWND) string {
	buf := make([]uint16, 256)
	n, err := windows.GetClassName(hw, &buf[0], int32(len(buf)))
	if err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// windowText reads a control's caption with WM_GETTEXT: GetWindowText does
// not read the text of another process's controls.
func windowText(hw windows.HWND) string {
	buf := make([]uint16, 256)
	var n uintptr
	r, _, _ := procSendMessageTimeoutW.Call(uintptr(hw), wmGetText, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])),
		smtoAbortIfHung, 500, uintptr(unsafe.Pointer(&n)))
	if r == 0 || n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:min(int(n), len(buf))])
}

// enumWindows lists the top-level windows (parent 0) or parent's
// descendants. The callback cannot carry a Go pointer through its uintptr
// parameter (go vet: unsafeptr), so results go through enumOut under
// enumMu; the callback runs synchronously inside the Enum call. It is made
// once: Windows callbacks are a limited resource in Go.
var (
	enumMu  sync.Mutex
	enumOut []windows.HWND
	enumCB  = windows.NewCallback(func(hw windows.HWND, _ uintptr) uintptr {
		if len(enumOut) < 4096 {
			enumOut = append(enumOut, hw)
		}
		return 1
	})
)

func enumWindows(parent windows.HWND) []windows.HWND {
	enumMu.Lock()
	defer enumMu.Unlock()
	enumOut = nil
	if parent == 0 {
		windows.EnumWindows(enumCB, nil)
	} else {
		windows.EnumChildWindows(parent, enumCB, nil)
	}
	out := enumOut
	enumOut = nil
	return out
}
