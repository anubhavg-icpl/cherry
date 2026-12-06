//go:build windows

// openurl_windows.go: open a URL run in the console user's browser (#19).
//
// The agent is a service in session 0, where a browser would be invisible.
// So it takes the token of the user logged in at the console
// (WTSQueryUserToken: services running as LocalSystem hold the needed
// SeTcbPrivilege), builds that user's environment, and starts
// `explorer.exe "<url>"` on winsta0\default with CreateProcessAsUser:
// explorer hands the URL to the user's default browser, running as the
// user. When the agent is not a service (run by hand in a user session),
// there is no such token and it starts explorer directly instead.
// The URL contains no quote (runurl.Check), so quoting it is sufficient.
package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func init() { openBrowser, startSample = openBrowserWindows, startSampleWindows }

func openBrowserWindows(url, _ string) error {
	explorer := filepath.Join(os.Getenv("SystemRoot"), "explorer.exe")
	return explorerAsConsoleUser(url, func() error {
		return exec.Command(explorer, url).Start() // not a service: already in the user's session
	})
}

// startSampleWindows starts a sample the way a double-click does:
// `explorer.exe "<path>"` in the console user's session, so the shell's
// file association applies and the sample's parent is the user's
// explorer. With no one logged in at the console (a cloud guest) it falls
// back to `cmd /c start` from the agent's own session; the path contains
// no quote (sample.ValidEntry).
func startSampleWindows(path, _ string) error {
	return explorerAsConsoleUser(path, func() error {
		c := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/c", "start", "", path)
		c.Dir = filepath.Dir(path)
		return c.Start()
	})
}

// explorerAsConsoleUser runs `explorer.exe "<target>"` as the console user,
// or fallback when there is no console user token.
func explorerAsConsoleUser(target string, fallback func() error) error {
	explorer := filepath.Join(os.Getenv("SystemRoot"), "explorer.exe")
	var tok windows.Token
	if err := windows.WTSQueryUserToken(windows.WTSGetActiveConsoleSessionId(), &tok); err != nil {
		return fallback()
	}
	defer tok.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)
	cmdline, err := windows.UTF16PtrFromString(`"` + explorer + `" "` + target + `"`)
	if err != nil {
		return err
	}
	desktop, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desktop}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, nil, cmdline, nil, nil, false,
		windows.CREATE_UNICODE_ENVIRONMENT, env, nil, &si, &pi); err != nil {
		return err
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return nil
}
