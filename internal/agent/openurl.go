// openurl.go: URL runs (#19). Instead of a zip, the host serves a URL at
// GET /url; the agent puts a shortcut to it in Dest (so the analyst can
// reopen it) and opens it in the logged-in user's default browser.
//
// This is the one place the agent starts something on the analyst's
// behalf: the analyst asked for exactly this URL to be opened. The URL is
// re-validated here (runurl.Check) because it becomes a command-line
// argument (explorer.exe on Windows, xdg-open on Linux); the browser it
// launches runs as the logged-in user, never as SYSTEM/root.
package agent

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"

	"github.com/anubhavg-icpl/cherry/internal/runurl"
)

// openBrowser opens url as the owner of home in their desktop session
// (openurl_windows.go, sys_linux.go set it); Config.OpenURL overrides it.
var openBrowser = func(url, home string) error { return errNoBrowser }

type browserError string

func (e browserError) Error() string { return string(e) }

const errNoBrowser = browserError("opening a browser is supported on Windows and Linux guests only")

// fetchRunURL returns the run's URL, or ok=false on a file run (404).
func (a *Agent) fetchRunURL(ctx context.Context) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.BaseURL+"/url", nil)
	if err != nil {
		return "", false
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, runurl.MaxLen+1))
	u, err := runurl.Check(string(b))
	if err != nil {
		a.cfg.Logf("url run: refusing %q: %v", b, err)
		return "", false
	}
	return u, true
}

// shortcut is the file that reopens url with a double-click on goos.
func shortcut(goos, url string) (name, content string) {
	if goos == "windows" {
		return "Submitted URL.url", "[InternetShortcut]\r\nURL=" + url + "\r\n"
	}
	return "submitted-url.desktop", "[Desktop Entry]\nType=Link\nName=Submitted URL\nIcon=text-html\nURL=" + url + "\n"
}

// openRunURL writes the shortcut, then opens the browser. Failures are
// logged, not fatal: the shortcut is the analyst's fallback.
func (a *Agent) openRunURL(url string) {
	if err := os.MkdirAll(a.cfg.Dest, 0o755); err != nil {
		a.cfg.Logf("url run: %v", err)
	} else {
		name, content := shortcut(runtime.GOOS, url)
		if err := os.WriteFile(filepath.Join(a.cfg.Dest, name), []byte(content), 0o644); err != nil {
			a.cfg.Logf("url run: shortcut: %v", err)
		} else if err := handOver(a.cfg.Dest); err != nil {
			a.cfg.Logf("url run: %v", err)
		}
	}
	// Dest is <home>/Desktop/temp (cmd/cherry-agent).
	home := filepath.Dir(filepath.Dir(a.cfg.Dest))
	open := openBrowser
	if a.cfg.OpenURL != nil {
		open = a.cfg.OpenURL
	}
	if err := open(url, home); err != nil {
		a.cfg.Logf("url run: could not open the browser (%v); the shortcut is in %s", err, a.cfg.Dest)
	}
}
