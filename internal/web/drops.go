// drops.go: download a file the sample dropped (#18).
//
// The bytes are live malware. They are served only as an attachment, as
// application/octet-stream with nosniff and a sandbox CSP, under a name the
// host chose (<sha256>.bin), never the guest's name or extension, so that
// a browser never renders or runs them and a double-click on the saved
// file does not execute it.
package web

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func validSHA256(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

// pcapName is the capture's file name inside Cfg.PCAPDir (#29).
const pcapName = "run.pcapng"

// handlePCAP serves the run's packet capture as a download, never inline.
func (s *Server) handlePCAP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validSessionID(id) {
		writeErr(w, 400, "bad session id")
		return
	}
	f, err := os.Open(filepath.Join(s.d.Cfg.PCAPDir(id), pcapName))
	if err != nil {
		writeErr(w, 404, "no packet capture for this session")
		return
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "application/vnd.tcpdump.pcap")
	h.Set("Content-Disposition", `attachment; filename="cherry-`+id+`.pcapng"`)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	var mod time.Time
	if fi, err := f.Stat(); err == nil {
		mod = fi.ModTime()
	}
	http.ServeContent(w, r, "", mod, f)
}

func (s *Server) handleDrop(w http.ResponseWriter, r *http.Request) {
	id, sum := r.PathValue("id"), r.PathValue("sha256")
	if !validSessionID(id) || !validSHA256(sum) {
		writeErr(w, 400, "bad session id or hash")
		return
	}
	f, err := os.Open(filepath.Join(s.d.Cfg.DropsDir(id), sum))
	if err != nil {
		writeErr(w, 404, "no such dropped file")
		return
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+sum+`.bin"`)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	h.Set("Cache-Control", "no-store")
	var mod time.Time
	if fi, err := f.Stat(); err == nil {
		mod = fi.ModTime()
	}
	http.ServeContent(w, r, "", mod, f)
}
