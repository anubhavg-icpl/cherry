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

func init() { openBrowser = openBrowserWindows }

func openBrowserWindows(url, _ string) error {
	explorer := filepath.Join(os.Getenv("SystemRoot"), "explorer.exe")
	var tok windows.Token
	if err := windows.WTSQueryUserToken(windows.WTSGetActiveConsoleSessionId(), &tok); err != nil {
		return exec.Command(explorer, url).Start() // not a service: already in the user's session
	}
	defer tok.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)
	cmdline, err := windows.UTF16PtrFromString(`"` + explorer + `" "` + url + `"`)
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
