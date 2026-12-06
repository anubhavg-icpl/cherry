// screen.go: POST /api/screen, how a remote guest tells the host the password
// of its screen server (internal/rfb in the agent, or any VNC server a Linux
// desktop image runs).
//
// Wire: {"password": "<1-64 printable ASCII>"}. Reply "ok". Only the guest
// bound to the running session may call it (409 otherwise, as for /api/post);
// 400 for a body or password the session store refuses.
//
// The guest never says WHERE its screen server is: the host dials the address
// this request came from on config.ScreenPort (session/screen.go). Fields
// other than "password" are ignored, so a guest that sends an address gets
// nothing from it. The password is kept in memory only and is never logged
// here or written to the session record.
package guestapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/anubhavg-icpl/cherry/internal/session"
)

// maxScreenReport bounds the body: a password is at most
// session.MaxScreenPassword bytes, the rest is JSON framing.
const maxScreenReport = 1 << 10

func (s *Server) screen(w http.ResponseWriter, r *http.Request) {
	_, err := s.sessionFor(r)
	s.touch(err) // a report is also a keepalive
	if err != nil {
		http.Error(w, conflictText(err), http.StatusConflict)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxScreenReport)).Decode(&req); err != nil {
		http.Error(w, `expected {"password": "..."}`, http.StatusBadRequest)
		return
	}
	switch err := s.Store.SetScreenFrom(guestAddr(r), req.Password); {
	case errors.Is(err, session.ErrNoActiveSession), errors.Is(err, session.ErrNotSessionGuest):
		http.Error(w, conflictText(err), http.StatusConflict) // the session ended or changed hands meanwhile
	case err != nil:
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		text(w, []byte("ok"))
	}
}
