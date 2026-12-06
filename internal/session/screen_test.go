package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var (
	guestA = netip.MustParseAddr("10.77.2.10")
	guestB = netip.MustParseAddr("10.77.2.99")
)

const pw = "Zk3!q9Rw"

// boundStore is a running session claimed by guestA.
func boundStore(t *testing.T) (*Store, string) {
	t.Helper()
	s := NewStore(t.TempDir())
	id, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Claim(guestA); err != nil {
		t.Fatal(err)
	}
	return s, id
}

// The Screen tab dials whatever Screen() names. The guest chooses the
// password and nothing else: the address is the one bound to the session, so
// a sample cannot aim the host at another machine.
func TestScreenTargetIsTheBoundGuestAndTheReportedPassword(t *testing.T) {
	s, id := boundStore(t)
	if _, ok := s.Screen(); ok {
		t.Fatal("a screen target exists before the guest reported one")
	}
	if err := s.SetScreenFrom(guestA, pw); err != nil {
		t.Fatal(err)
	}
	sc, ok := s.Screen()
	if !ok || sc.Session != id || sc.Guest != guestA || sc.Password.Reveal() != pw {
		t.Fatalf("Screen = %+v, %v", sc, ok)
	}
}

// A stale guest, another analyst's instance or the sample's neighbour must
// not be able to replace the password the host will use.
func TestOnlyTheBoundGuestMayReportAScreenPassword(t *testing.T) {
	s, _ := boundStore(t)
	s.SetScreenFrom(guestA, pw)
	if err := s.SetScreenFrom(guestB, "attacker1"); !errors.Is(err, ErrNotSessionGuest) {
		t.Fatalf("other guest: %v, want ErrNotSessionGuest", err)
	}
	if sc, _ := s.Screen(); sc.Password.Reveal() != pw {
		t.Fatalf("the other guest replaced the password: %q", sc.Password.Reveal())
	}
	// Before anyone claimed the session nobody may report.
	u := NewStore(t.TempDir())
	u.Start()
	if err := u.SetScreenFrom(guestA, pw); !errors.Is(err, ErrNotSessionGuest) {
		t.Fatalf("unclaimed session: %v, want ErrNotSessionGuest", err)
	}
	// Outside a session there is nothing to attach it to.
	s.Stop()
	if err := s.SetScreenFrom(guestA, pw); !errors.Is(err, ErrNoActiveSession) {
		t.Fatalf("stopped session: %v, want ErrNoActiveSession", err)
	}
}

// The guest is replaced by the next run's: its password must not outlive the
// session (the next run's guest is a different machine).
func TestScreenPasswordDiesWithTheSession(t *testing.T) {
	s, _ := boundStore(t)
	s.SetScreenFrom(guestA, pw)
	s.Stop()
	if _, ok := s.Screen(); ok {
		t.Fatal("Screen() answers after Stop")
	}
	s, _ = boundStore(t)
	s.SetScreenFrom(guestA, pw)
	s.Start() // the next run, before anyone claims it
	s.Claim(guestA)
	if _, ok := s.Screen(); ok {
		t.Fatal("the previous run's password is still there after Start")
	}
}

// The guest agent restarts its screen server with a fresh password when the
// helper dies; the newest report wins.
func TestScreenPasswordCanBeReplacedByItsGuest(t *testing.T) {
	s, _ := boundStore(t)
	s.SetScreenFrom(guestA, pw)
	s.SetScreenFrom(guestA, "N3wPassw")
	if sc, _ := s.Screen(); sc.Password.Reveal() != "N3wPassw" {
		t.Fatalf("password %q", sc.Password.Reveal())
	}
}

// The password is guest-controlled bytes that end up in a VNC key and in
// memory; keep it to boring characters and a bounded size.
func TestBadScreenPasswordsAreRefused(t *testing.T) {
	s, _ := boundStore(t)
	for _, bad := range []string{"", "has space", "tab\there", "nul\x00", "café", "new\nline", strings.Repeat("a", MaxScreenPassword+1)} {
		if err := s.SetScreenFrom(guestA, bad); !errors.Is(err, ErrBadScreenPassword) {
			t.Errorf("%q: %v, want ErrBadScreenPassword", bad, err)
		}
	}
	if _, ok := s.Screen(); ok {
		t.Fatal("a refused password was stored")
	}
	if err := s.SetScreenFrom(guestA, strings.Repeat("a", MaxScreenPassword)); err != nil {
		t.Fatalf("a %d character password: %v", MaxScreenPassword, err)
	}
}

// Whoever prints a Screen (a debug log, a %+v in an error, a JSON dump of a
// struct that embeds it) must not print the password.
func TestScreenPasswordDoesNotShowItselfWhenFormatted(t *testing.T) {
	s, _ := boundStore(t)
	s.SetScreenFrom(guestA, pw)
	sc, _ := s.Screen()
	j, _ := json.Marshal(sc)
	for _, out := range []string{fmt.Sprintf("%v", sc), fmt.Sprintf("%+v", sc), fmt.Sprintf("%#v", sc), fmt.Sprintf("%s", sc.Password), string(j)} {
		if strings.Contains(out, pw) {
			t.Errorf("the password shows in %q", out)
		}
	}
}

// The session directory is what exports, reports and replays read. The
// password is for the host's memory only.
func TestScreenPasswordIsNeverWrittenToTheSessionDirectory(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	s.Start()
	s.Claim(guestA)
	if err := s.SetScreenFrom(guestA, pw); err != nil {
		t.Fatal(err)
	}
	s.Append("proc", []byte(`{}`)) // make sure the log exists
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(files) == 0 {
		t.Fatal("no session files to inspect")
	}
	for _, f := range files {
		if b, _ := os.ReadFile(f); strings.Contains(string(b), pw) {
			t.Errorf("%s contains the screen password", f)
		}
	}
}
