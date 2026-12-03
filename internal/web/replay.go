// Read-only endpoints: session list, time-travel view, screenshots, AI verdict.
//
// Invariants:
//   - "at" is always seconds since the session's FIRST event (what the slider
//     shows) and covers that whole second; it is converted to an absolute
//     unix-ms cutoff (end of second N) here, so Builder
//     and screenshot filenames only ever deal in absolute time.
//   - Session ids come from the URL and reach the filesystem: validate first.
package web

import (
	"context"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	list, err := s.d.Store.List()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

func validSessionID(id string) bool {
	if len(id) != 36 {
		return false
	}
	return strings.Trim(id, "0123456789abcdefABCDEF-") == ""
}

// cutoff parses ?at= against the session's first event. ok=false means the
// response was already written. An absent "at" yields 0 (= no limit).
func (s *Server) cutoff(w http.ResponseWriter, r *http.Request, first int64) (ms int64, ok bool) {
	raw := r.URL.Query().Get("at")
	if raw == "" {
		return 0, true
	}
	at, err := strconv.ParseFloat(raw, 64)
	if err != nil || at < 0 || math.IsNaN(at) || math.IsInf(at, 0) {
		writeErr(w, 400, "at must be a non-negative number of seconds")
		return 0, false
	}
	// Cards label time in whole seconds rounded down ("+0 s" = 0..999 ms), so
	// at=N must include all of second N; cutting at exactly N*1000 ms hid
	// events labelled "+N s" (found by the browser e2e replaying at 0 s).
	return first + (int64(math.Floor(at))+1)*1000 - 1, true
}

func (s *Server) handleView(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validSessionID(id) {
		writeErr(w, 400, "bad session id")
		return
	}
	events, err := s.d.Store.Load(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var until int64
	if len(events) > 0 {
		var ok bool
		if until, ok = s.cutoff(w, r, events[0].TS); !ok {
			return
		}
	}
	writeJSON(w, 200, s.d.Builder.Build(events, until))
}

func (s *Server) handleScreenshot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validSessionID(id) {
		writeErr(w, 400, "bad session id")
		return
	}
	limit := int64(math.MaxInt64)
	if r.URL.Query().Get("at") != "" {
		events, err := s.d.Store.Load(id)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if len(events) == 0 {
			writeErr(w, 404, "no screenshot")
			return
		}
		var ok bool
		if limit, ok = s.cutoff(w, r, events[0].TS); !ok {
			return
		}
	}
	dir := s.d.Cfg.ScreenshotsDir(id)
	ents, _ := os.ReadDir(dir) // a missing dir just means no screenshots
	best := int64(-1)
	for _, e := range ents {
		base, isPNG := strings.CutSuffix(e.Name(), ".png")
		ts, err := strconv.ParseInt(base, 10, 64)
		if !isPNG || err != nil {
			continue
		}
		if ts <= limit && ts > best {
			best = ts
		}
	}
	if best < 0 {
		writeErr(w, 404, "no screenshot")
		return
	}
	b, err := os.ReadFile(filepath.Join(dir, strconv.FormatInt(best, 10)+".png"))
	if err != nil {
		writeErr(w, 404, "no screenshot")
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

func (s *Server) handleAI(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Summary string `json:"summary"`
	}
	if !decode(w, r, &b) {
		return
	}
	if strings.TrimSpace(b.Summary) == "" {
		writeErr(w, 400, "summary is required")
		return
	}
	// Bounded so the UI can never sit on "Asking AI..." forever (the Python bug).
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	mal, why, err := s.d.AI.Classify(ctx, b.Summary)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "AI request failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"malicious": mal, "explanation": why})
}
