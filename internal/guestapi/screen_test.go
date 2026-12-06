package guestapi

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

const screenPW = "Zk3!q9Rw"

// bound starts a session and has guestA claim it, as the agent does by
// polling /currentsession.
func (e *bindEnv) bound(t *testing.T) string {
	t.Helper()
	id, _ := e.st.Start()
	if _, body := e.do(guestA, "GET", "/currentsession", ""); body != id {
		t.Fatalf("guest A could not claim: %q", body)
	}
	return id
}

func TestBoundGuestReportsItsScreenPassword(t *testing.T) {
	e := newBindEnv(t)
	id := e.bound(t)
	if code, body := e.do(guestA, "POST", "/api/screen", `{"password":"`+screenPW+`"}`); code != http.StatusOK || body != "ok" {
		t.Fatalf("POST /api/screen = %d %q", code, body)
	}
	sc, ok := e.st.Screen()
	if !ok || sc.Session != id || sc.Guest != netip.MustParseAddr(guestA) || sc.Password.Reveal() != screenPW {
		t.Fatalf("Screen = %+v, %v", sc, ok)
	}
}

// Another guest on the subnet (the AWS lab's stale instance) must neither
// learn anything nor replace the password the host will authenticate with.
func TestOtherGuestCannotReportAScreenPassword(t *testing.T) {
	e := newBindEnv(t)
	e.bound(t)
	e.do(guestA, "POST", "/api/screen", `{"password":"`+screenPW+`"}`)
	if code, _ := e.do(guestB, "POST", "/api/screen", `{"password":"evilpass"}`); code != http.StatusConflict {
		t.Fatalf("other guest: %d, want 409", code)
	}
	if sc, _ := e.st.Screen(); sc.Password.Reveal() != screenPW {
		t.Fatalf("the other guest replaced the password: %q", sc.Password.Reveal())
	}
	// Nor before anyone claimed, nor outside a session.
	e2 := newBindEnv(t)
	e2.st.Start()
	if code, _ := e2.do(guestA, "POST", "/api/screen", `{"password":"`+screenPW+`"}`); code != http.StatusConflict {
		t.Fatalf("unclaimed session: %d, want 409", code)
	}
	e2.st.Stop()
	if code, _ := e2.do(guestA, "POST", "/api/screen", `{"password":"`+screenPW+`"}`); code != http.StatusConflict {
		t.Fatalf("no session: %d, want 409", code)
	}
}

// The guest says what its password is and nothing about where it is: a
// sample that adds its own idea of an address or port gets ignored, the
// host still dials the guest that sent the request.
func TestScreenReportCannotNameAnotherTarget(t *testing.T) {
	e := newBindEnv(t)
	e.bound(t)
	body := `{"password":"` + screenPW + `","host":"10.0.0.5","addr":"169.254.169.254","port":22,"ip":"10.77.2.99"}`
	if code, _ := e.do(guestA, "POST", "/api/screen", body); code != http.StatusOK {
		t.Fatalf("POST = %d", code)
	}
	if sc, _ := e.st.Screen(); sc.Guest != netip.MustParseAddr(guestA) {
		t.Fatalf("screen target %v, want the reporting guest %s", sc.Guest, guestA)
	}
}

func TestBadScreenReportsAreRefusedAndStoreNothing(t *testing.T) {
	e := newBindEnv(t)
	e.bound(t)
	for name, body := range map[string]string{
		"not json":            `password=abc`,
		"empty object":        `{}`,
		"empty password":      `{"password":""}`,
		"password with space": `{"password":"has space"}`,
		"too long":            `{"password":"` + strings.Repeat("a", 65) + `"}`,
		"a huge body":         `{"password":"abc","pad":"` + strings.Repeat("x", 4096) + `"}`,
		"password not text":   `{"password":12345678}`,
	} {
		if code, _ := e.do(guestA, "POST", "/api/screen", body); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, code)
		}
	}
	if _, ok := e.st.Screen(); ok {
		t.Fatal("a refused report was stored")
	}
}

// The session record is what exports and reports read; the password must
// never be in it.
func TestScreenReportIsNotRecordedInTheSession(t *testing.T) {
	e := newBindEnv(t)
	id := e.bound(t)
	e.do(guestA, "POST", "/api/screen", `{"password":"`+screenPW+`"}`)
	evs, err := e.st.Load(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if strings.Contains(string(ev.Data), screenPW) {
			t.Fatalf("the password is in event %q: %s", ev.Type, ev.Data)
		}
	}
}
