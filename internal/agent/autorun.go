// autorun.go: start the sample by itself, as any.run does.
//
// The host serves the zip entry to start at GET /autorun (404 = the
// analyst starts it). The agent starts it once every collector has its
// baseline, as the owner of the analyst's home (openurl_windows.go,
// sys_linux.go: a double-click on Windows, an exec on Linux), never as
// SYSTEM/root unless the guest has no logged-in user at all (Windows
// cloud guests: the fallback runs from the agent's session). The name is
// re-validated here because it becomes a command-line argument.
package agent

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/anubhavg-icpl/cherry/internal/sample"
)

// startSample starts path as the owner of home; set per OS.
var startSample = func(path, home string) error { return errNoBrowser }

// fetchAutorun returns the entry to start, or "".
func (a *Agent) fetchAutorun(ctx context.Context) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.BaseURL+"/autorun", nil)
	if err != nil {
		return ""
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err := sample.ValidEntry(string(b)); err != nil {
		a.cfg.Logf("autorun: refusing %q: %v", b, err)
		return ""
	}
	return string(b)
}

// startAutorun starts entry (relative to Dest), logs the outcome and
// returns the started file's path, or "" when nothing was started.
func (a *Agent) startAutorun(entry string) string {
	p := filepath.Join(a.cfg.Dest, filepath.FromSlash(entry))
	if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
		a.cfg.Logf("autorun: %s is not an extracted file: %v", entry, err)
		return ""
	}
	home := filepath.Dir(filepath.Dir(a.cfg.Dest)) // Dest is <home>/Desktop/temp
	start := startSample
	if a.cfg.StartSample != nil {
		start = a.cfg.StartSample
	}
	if err := start(p, home); err != nil {
		a.cfg.Logf("autorun: starting %s: %v", p, err)
		return ""
	}
	a.cfg.Logf("autorun: started %s", p)
	return p
}
