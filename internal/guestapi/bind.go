// bind.go: the guest API's side of "one guest per session"
// (session/guest.go owns the binding and its reasons).
//
// The guest's address is r.RemoteAddr. The API is served straight off the
// netguard listener (cmd/cherry), with no proxy in front, so that is the
// guest's own address; X-Forwarded-For and the like are guest-controlled
// and never read.
//
// Refusals are logged once per address per session, at most maxRefusalLogs
// addresses: a stale guest polls every few seconds and would flood the log.
package guestapi

import (
	"errors"
	"net/http"
	"net/netip"
	"sync"

	"github.com/anubhavg-icpl/cherry/internal/session"
)

const maxRefusalLogs = 32

// guestAddr is the request's peer address; the zero Addr if unparsable,
// which the Store treats as nobody's.
func guestAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// claim binds the running session to the requesting guest if it is free,
// and returns its id (session.Store.Claim). The binding and every refusal
// are logged.
func (s *Server) claim(r *http.Request) (string, error) {
	g := guestAddr(r)
	id, claimed, err := s.Store.Claim(g)
	if claimed {
		s.logf("guestapi: session %s is bound to guest %s; other guests are refused until it ends", id, g)
	}
	s.refused(g, err)
	return id, err
}

// sessionFor is the running session's id if the requester is its guest.
func (s *Server) sessionFor(r *http.Request) (string, error) {
	g := guestAddr(r)
	id, err := s.Store.SessionFor(g)
	s.refused(g, err)
	return id, err
}

// touch counts a request as a guest keepalive unless it came from a guest
// the running session refused: between runs every guest's poll counts (the
// UI's "agent seen"), during a run only its own guest's.
func (s *Server) touch(err error) {
	if !errors.Is(err, session.ErrNotSessionGuest) {
		s.Store.Touch()
	}
}

func conflictText(err error) string {
	if errors.Is(err, session.ErrNotSessionGuest) {
		return "the running session belongs to another guest"
	}
	return "no active session"
}

func (s *Server) logf(f string, a ...any) {
	if s.Logf != nil {
		s.Logf(f, a...)
	}
}

// refusals remembers which addresses were already logged for a session.
type refusals struct {
	mu      sync.Mutex
	session string
	seen    map[netip.Addr]bool
}

// refused logs g's first refusal in the current session.
func (s *Server) refused(g netip.Addr, err error) {
	if !errors.Is(err, session.ErrNotSessionGuest) {
		return
	}
	id, _ := s.Store.Current()
	bound := s.Store.Guest()
	rf := &s.refusals
	rf.mu.Lock()
	if rf.session != id || rf.seen == nil {
		rf.session, rf.seen = id, map[netip.Addr]bool{}
	}
	first := !rf.seen[g] && len(rf.seen) < maxRefusalLogs
	if first {
		rf.seen[g] = true
	}
	last := first && len(rf.seen) == maxRefusalLogs
	rf.mu.Unlock()
	if !first {
		return
	}
	who := "no guest has claimed it yet"
	if bound.IsValid() {
		who = "it is bound to " + bound.String()
	} else if e := s.Store.ExpectedGuest(); e.IsValid() {
		who = "the run is for guest " + e.String()
	}
	s.logf("guestapi: refused guest %s for session %s: %s", g, id, who)
	if last {
		s.logf("guestapi: session %s: %d guests refused; further ones are not logged", id, maxRefusalLogs)
	}
}
