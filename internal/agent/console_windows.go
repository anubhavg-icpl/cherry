//go:build windows

// console_windows.go: how the agent starts a helper in the console user's
// session. Shared by the simulated user (human_windows.go) and the screen
// server (screen_windows.go); both must run on the user's desktop, which a
// SYSTEM service in session 0 cannot see or drive.
//
// Like explorerAsConsoleUser (openurl_windows.go) it takes the console user's
// token and runs `cherry-agent <args>` with CreateProcessAsUser on
// winsta0\default, CREATE_NO_WINDOW (the agent is a console binary: no
// console window may pop up on the analyst's screen) and CREATE_SUSPENDED:
// the PID is hidden from every collector BEFORE the helper runs.
//
// Its stdin is the read end of a pipe whose write end only the agent holds
// (the handle list makes the pipe ends the only handles inherited): closing
// it, or the agent dying, is the helper's EOF and it exits. A helper that
// wants to talk back (the screen server) also gets a stdout/stderr pipe;
// the agent closes its own copy of that pipe's write end after the launch, so
// the helper's exit is EOF for the agent's reader.
package agent

import (
	"fmt"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// consoleChild is a started helper. The zero value is not usable.
type consoleChild struct {
	pid  uint32
	proc windows.Handle
	once sync.Once

	mu    sync.Mutex // serializes writes with the close
	stdin *os.File   // the agent's end of the helper's stdin pipe
	out   *os.File   // the agent's end of its stdout+stderr pipe; nil unless asked for
}

// startConsoleChild runs `<this exe> <args>` as the console user. hide is
// called with the PID while the process is still suspended. args must not
// contain a '"' the caller has not meant to quote with.
func startConsoleChild(args string, wantOutput bool, hide func(pid uint32)) (*consoleChild, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// The user's token, as explorerAsConsoleUser takes it. Without one the
	// agent runs by hand: fine in a user session, pointless in session 0
	// (no interactive desktop to drive).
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
	// The exe path holds no '"' (not a legal Windows file-name character).
	cmdline, err := windows.UTF16PtrFromString(fmt.Sprintf(`"%s" %s`, exe, args))
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}

	var inR, inW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, &sa, 0); err != nil {
		return nil, err
	}
	defer windows.CloseHandle(inR) // the child has its own copy
	ok := false
	defer func() {
		if !ok {
			windows.CloseHandle(inW)
		}
	}()
	if err := windows.SetHandleInformation(inW, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		return nil, err
	}
	inherit := []windows.Handle{inR}

	var outR, outW windows.Handle
	if wantOutput {
		if err := windows.CreatePipe(&outR, &outW, &sa, 0); err != nil {
			return nil, err
		}
		defer windows.CloseHandle(outW) // only the child keeps the write end: its exit is EOF here
		defer func() {
			if !ok {
				windows.CloseHandle(outR)
			}
		}()
		if err := windows.SetHandleInformation(outR, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
			return nil, err
		}
		inherit = append(inherit, outW)
	}

	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, err
	}
	defer attrs.Delete()
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&inherit[0]),
		uintptr(len(inherit))*unsafe.Sizeof(inherit[0])); err != nil {
		return nil, err
	}
	desktop, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop = desktop
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput = inR
	if wantOutput {
		si.StdOutput, si.StdErr = outW, outW
	}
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
	c := &consoleChild{pid: pi.ProcessId, proc: pi.Process, stdin: os.NewFile(uintptr(inW), "helper-stdin")}
	if wantOutput {
		c.out = os.NewFile(uintptr(outR), "helper-output")
	}
	return c, nil
}

// write sends b to the helper's stdin; errors (the helper is gone, or stop
// ran) are the caller's non-event.
func (c *consoleChild) write(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.stdin.Write(b)
	return err
}

// stop closes the pipe (the helper exits by itself, within a tick), then
// waits; a helper that has not exited after 3 s is terminated. The process
// handle is closed LAST: until then its PID cannot be reused (the caller
// unhides it after stop). Safe to call twice.
func (c *consoleChild) stop() {
	c.once.Do(func() {
		c.mu.Lock()
		c.stdin.Close()
		c.mu.Unlock()
		if ev, _ := windows.WaitForSingleObject(c.proc, 3000); ev != windows.WAIT_OBJECT_0 {
			windows.TerminateProcess(c.proc, 1)
			windows.WaitForSingleObject(c.proc, 2000)
		}
		windows.CloseHandle(c.proc)
	})
}
