// screen.go: the running session's screen server, as far as the host knows it.
//
// In remote mode a guest's desktop is served by the guest itself (the agent's
// screen server, internal/rfb, or any VNC server a Linux desktop image runs)
// and the HOST dials it: the Screen tab (internal/web/screen.go) and replay
// screenshots (cmd/cherry/remote.go). The host needs two facts: where to dial
// and the password.
//
// Invariants:
//   - WHERE is never guest-supplied. The target is the guest bound to the
//     session (guest.go) on the fixed config.ScreenPort. The guest reports a
//     password and nothing else, so a sample that posts to the guest API
//     cannot point the host at another machine or port.
//   - Only the bound guest may report, so a stale or neighbouring guest cannot
//     replace the password of the run's screen.
//   - The password lives in memory for the session and nowhere else: it is
//     never an event (the session log is a file the report, the export and the
//     replay read), and Secret prints and marshals as "[redacted]" so a log
//     line or JSON dump of a Screen cannot leak it. Stop and Start clear it
//     with the guest binding.
package session

import (
	"errors"
	"net/netip"
)

// MaxScreenPassword bounds the reported password. VNC Authentication uses
// the first 8 bytes; the rest is room for a longer one a Linux image's own
// VNC server was configured with.
const MaxScreenPassword = 64

// ErrBadScreenPassword: not 1..MaxScreenPassword printable ASCII characters
// (space excluded). Narrow on purpose: the value comes from the guest.
var ErrBadScreenPassword = errors.New("session: the screen password must be 1-64 printable ASCII characters")

// Secret is a string that does not show itself: every formatting and
// marshalling path yields "[redacted]". Reveal is the one way out, called by
// the code that is about to use it as a VNC password.
type Secret string

func (Secret) String() string               { return "[redacted]" }
func (Secret) GoString() string             { return `"[redacted]"` }
func (Secret) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

// Reveal returns the secret.
func (s Secret) Reveal() string { return string(s) }

// Screen is where and how to reach the running session's screen server.
type Screen struct {
	Session  string
	Guest    netip.Addr // the guest bound to the session; dial this on config.ScreenPort
	Password Secret
}

// SetScreenFrom records the screen password guest reports for the running
// session, replacing an earlier one (the agent restarts its screen server
// with a new password). Errors: ErrNoActiveSession, ErrNotSessionGuest,
// ErrBadScreenPassword.
func (s *Store) SetScreenFrom(guest netip.Addr, password string) error {
	if !validScreenPassword(password) {
		return ErrBadScreenPassword
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.boundLocked(guest); err != nil {
		return err
	}
	s.screen = Secret(password)
	return nil
}

// Screen is the running session's screen target. ok is false when no session
// runs, no guest has claimed it, or its guest has not reported a screen
// server.
func (s *Store) Screen() (sc Screen, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active || !s.guest.IsValid() || s.screen == "" {
		return Screen{}, false
	}
	return Screen{Session: s.current, Guest: s.guest, Password: s.screen}, true
}

func validScreenPassword(p string) bool {
	if p == "" || len(p) > MaxScreenPassword {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x21 || p[i] > 0x7e {
			return false
		}
	}
	return true
}
