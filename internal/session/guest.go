// guest.go: one guest per session.
//
// Invariant: a running session belongs to exactly ONE guest address. The
// first guest that asks for the session (guestapi: GET /currentsession,
// /download or /url) while it is unbound claims it; from then on only that
// address may post events or drops, fetch the run's sample, URL or autorun
// entry, or have its HTTP(S) and DNS traffic recorded into it. Every other
// address is told "no" / 409 and is kept out of the record. Stop and Start
// clear the binding: it lives exactly as long as the session.
//
// Why: with libvirt there is one VM per run, so "the guest" was implicit.
// In remote mode (cmd/cherry/remote.go) guests are cloud instances on a
// shared subnet, and any other guest that polls during a run (an image-build
// instance, a stale guest, another analyst's VM) used to join the session
// and have its events mixed into the report.
//
// A run may name its guest up front (StartFor, the Run form's "guest"
// field); then only that address can claim. Without one the first claimer
// wins, which is the libvirt case and keeps it unchanged.
//
// The claim is recorded as a host-written "guest" event ({"IP": "..."}),
// written by the Store itself under its lock, so the report shows which
// guest ran it. Guest POSTs of that type are refused (guestapi) so a sample
// cannot forge it.
package session

import (
	"encoding/json"
	"errors"
	"net/netip"
)

var (
	// ErrNoActiveSession: no session is running.
	ErrNoActiveSession = errors.New("session: no active session")
	// ErrNotSessionGuest: a session runs but belongs to another guest, or
	// (for everything except a claim) to no guest yet.
	ErrNotSessionGuest = errors.New("session: the running session belongs to another guest")
)

// GuestEvent is the host-written record of the binding (event type "guest").
type GuestEvent struct {
	IP string `json:"IP"`
}

// StartFor begins a new session that only guest may claim; an invalid
// (zero) guest means the first guest to ask claims it, as Start does.
func (s *Store) StartFor(guest netip.Addr) (string, error) {
	id, err := s.Start()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	if s.current == id { // not replaced by a concurrent Start
		s.expect = guest.Unmap()
	}
	s.mu.Unlock()
	return id, nil
}

// Claim binds the running session to guest if it is unbound (and guest is
// the one StartFor named, if any), and returns its id. claimed is true only
// for the request that made the binding. Errors: ErrNoActiveSession,
// ErrNotSessionGuest.
func (s *Store) Claim(guest netip.Addr) (id string, claimed bool, err error) {
	guest = guest.Unmap()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active {
		return "", false, ErrNoActiveSession
	}
	switch {
	case !guest.IsValid():
		return "", false, ErrNotSessionGuest
	case s.guest.IsValid():
		if s.guest != guest {
			return "", false, ErrNotSessionGuest
		}
		return s.current, false, nil
	case s.expect.IsValid() && s.expect != guest:
		return "", false, ErrNotSessionGuest
	}
	s.guest = guest
	b, _ := json.Marshal(GuestEvent{IP: guest.String()})
	if _, err := s.appendLocked("guest", b); err != nil {
		// Refuse rather than run a session whose report cannot say who ran it.
		s.guest = netip.Addr{}
		return "", false, err
	}
	return s.current, true, nil
}

// SessionFor returns the running session's id if guest is the one bound to
// it. Errors: ErrNoActiveSession, ErrNotSessionGuest (another guest, or no
// guest has claimed it yet).
func (s *Store) SessionFor(guest netip.Addr) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.boundLocked(guest); err != nil {
		return "", err
	}
	return s.current, nil
}

// AppendFrom appends a guest-sent event to the running session if guest is
// bound to it; the check and the write are one critical section, so an
// event can never land in a session that a Stop/Start just replaced.
func (s *Store) AppendFrom(guest netip.Addr, typ string, data []byte) (Event, error) {
	if err := checkEvent(typ, data); err != nil {
		return Event{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.boundLocked(guest); err != nil {
		return Event{}, err
	}
	return s.appendLocked(typ, data)
}

// Records reports whether traffic from client belongs in the running
// session: client is its bound guest or, before the claim, the guest
// StartFor named. Before an unnamed session is claimed nothing is recorded
// (it has no guest yet). The proxy and DNS recorder ask this per request.
func (s *Store) Records(client netip.Addr) bool {
	client = client.Unmap()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active || !client.IsValid() {
		return false
	}
	if s.guest.IsValid() {
		return s.guest == client
	}
	return s.expect == client
}

// ExpectedGuest is the address the running session was started for
// (StartFor), or the zero Addr.
func (s *Store) ExpectedGuest() netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active {
		return netip.Addr{}
	}
	return s.expect
}

// Guest is the address bound to the running session, or the zero Addr.
func (s *Store) Guest() netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active {
		return netip.Addr{}
	}
	return s.guest
}

func (s *Store) boundLocked(guest netip.Addr) error {
	guest = guest.Unmap()
	switch {
	case !s.active:
		return ErrNoActiveSession
	case !guest.IsValid() || !s.guest.IsValid() || s.guest != guest:
		return ErrNotSessionGuest
	}
	return nil
}
