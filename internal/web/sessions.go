// sessions.go: name, tag and delete recorded sessions (#22).
//
// The rules for names and tags live in session.CleanMeta; this file only maps
// store errors to HTTP. Deleting also removes the session's screenshots,
// which live outside the store (config.ScreenshotsDir).
package web

import (
	"errors"
	"net/http"
	"os"

	"github.com/anubhavg-icpl/cherry/internal/session"
)

func (s *Server) handleSetMeta(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validSessionID(id) {
		writeErr(w, 400, "bad session id")
		return
	}
	var m session.Meta
	if !decode(w, r, &m) {
		return
	}
	m, err := s.d.Store.SetMeta(id, m)
	switch {
	case errors.Is(err, session.ErrNotFound):
		writeErr(w, 404, "no such session")
	case errors.Is(err, session.ErrInvalid):
		writeErr(w, 400, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		writeJSON(w, 200, m)
	}
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validSessionID(id) {
		writeErr(w, 400, "bad session id")
		return
	}
	switch err := s.d.Store.Delete(id); {
	case errors.Is(err, session.ErrNotFound):
		writeErr(w, 404, "no such session")
		return
	case errors.Is(err, session.ErrActive):
		writeErr(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.RemoveAll(s.d.Cfg.ScreenshotsDir(id)); err != nil {
		s.d.Logf("web: delete screenshots of %s: %v", id, err)
	}
	writeJSON(w, 200, map[string]string{"deleted": id})
}
