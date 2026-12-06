package guestapi

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/anubhavg-icpl/cherry/internal/session"
)

// Two guests on one guest network (remote mode: cloud instances on a
// shared subnet). Requests go to the handler directly so each can carry
// its own RemoteAddr.
const (
	guestA = "10.77.2.10"
	guestB = "10.77.2.99"
)

type bindEnv struct {
	h    http.Handler
	st   *session.Store
	dir  string
	mu   sync.Mutex
	logs []string
}

func newBindEnv(t *testing.T) *bindEnv {
	t.Helper()
	dir := t.TempDir()
	e := &bindEnv{st: session.NewStore(filepath.Join(dir, "sessions")), dir: dir}
	for name, body := range map[string]string{"current.zip": "PK\x03\x04zip", "current.url": "https://phish.example/", "current.autorun": "payload.exe"} {
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
	}
	e.h = (&Server{Store: e.st, SampleZip: filepath.Join(dir, "current.zip"), RunURL: filepath.Join(dir, "current.url"),
		Autorun: filepath.Join(dir, "current.autorun"), DropsDir: func(id string) string { return filepath.Join(dir, "drops", id) },
		Logf: func(f string, a ...any) { e.mu.Lock(); e.logs = append(e.logs, fmt.Sprintf(f, a...)); e.mu.Unlock() }}).Handler()
	return e
}

func (e *bindEnv) do(from, method, path, body string) (int, string) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = from + ":49152"
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Result().Body)
	return w.Code, string(b)
}

func (e *bindEnv) logged(sub string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, l := range e.logs {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// The AWS lab bug: a second guest polling during a run was handed the
// session and its events were mixed into the report.
func TestSecondGuestCannotJoinARunningSession(t *testing.T) {
	e := newBindEnv(t)
	id, _ := e.st.Start()
	if _, body := e.do(guestA, "GET", "/currentsession", ""); body != id {
		t.Fatalf("first guest: /currentsession = %q, want the session", body)
	}
	for range 3 { // a stale guest polls every few seconds
		if _, body := e.do(guestB, "GET", "/currentsession", ""); body != "no" {
			t.Fatalf("second guest: /currentsession = %q, want exactly no", body)
		}
	}
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/post/proc", `{"ProcessName":"b"}`},
		{"POST", "/api/drop", "MZ from b"},
		{"GET", "/download", ""},
		{"GET", "/url", ""},
		{"GET", "/autorun", ""},
	} {
		if code, _ := e.do(guestB, c.method, c.path, c.body); code != http.StatusConflict {
			t.Errorf("second guest %s %s: %d, want 409", c.method, c.path, code)
		}
	}
	if code, _ := e.do(guestA, "POST", "/api/post/proc", `{"ProcessName":"a"}`); code != 200 {
		t.Fatalf("the session's guest: post %d", code)
	}
	evs, _ := e.st.Load(id)
	if len(evs) != 2 || evs[0].Type != "guest" || evs[1].Type != "proc" || !strings.Contains(string(evs[1].Data), `"a"`) {
		t.Fatalf("events = %+v, want the binding then guest A's proc only", evs)
	}
	var g session.GuestEvent
	if json.Unmarshal(evs[0].Data, &g); g.IP != guestA {
		t.Fatalf("guest record = %s, want IP %s", evs[0].Data, guestA)
	}
	if ents, _ := os.ReadDir(filepath.Join(e.dir, "drops", id)); len(ents) != 0 {
		t.Fatalf("second guest's drop was stored: %v", ents)
	}
	if n := e.logged("refused guest " + guestB); n != 1 {
		t.Fatalf("refusals of %s logged %d times, want once", guestB, n)
	}
	if n := e.logged("bound to guest " + guestA); n != 1 {
		t.Fatalf("binding logged %d times, want once", n)
	}
}

// Posts carry no session id: an agent still reporting the previous run
// (or any guest that never polled) must not write into a new session
// before its guest has claimed it.
func TestPostBeforeAnyGuestClaimedTheSessionIsRefused(t *testing.T) {
	e := newBindEnv(t)
	id, _ := e.st.Start()
	if code, _ := e.do(guestA, "POST", "/api/post/proc", `{}`); code != http.StatusConflict {
		t.Fatalf("unclaimed post: %d, want 409", code)
	}
	if evs, _ := e.st.Load(id); len(evs) != 0 {
		t.Fatalf("unclaimed session recorded %+v", evs)
	}
}

// libvirt and remote runs reuse addresses across runs: the binding must
// end with its session, or the next run's guest would be refused.
func TestBindingEndsWithTheSession(t *testing.T) {
	e := newBindEnv(t)
	e.st.Start()
	e.do(guestA, "GET", "/currentsession", "")
	e.st.Stop()
	if _, body := e.do(guestB, "GET", "/currentsession", ""); body != "no" {
		t.Fatalf("between runs: %q", body)
	}
	id, _ := e.st.Start()
	if _, body := e.do(guestB, "GET", "/currentsession", ""); body != id {
		t.Fatalf("next run, new guest: %q, want %q", body, id)
	}
	if _, body := e.do(guestA, "GET", "/currentsession", ""); body != "no" {
		t.Fatalf("next run, previous guest: %q, want no", body)
	}
}

// A run that names its guest (the Run form's "guest") cannot be claimed
// by a faster other guest.
func TestRunForANamedGuestRefusesEveryOtherClaimer(t *testing.T) {
	e := newBindEnv(t)
	id, _ := e.st.StartFor(netip.MustParseAddr(guestA))
	if _, body := e.do(guestB, "GET", "/currentsession", ""); body != "no" {
		t.Fatalf("other guest polled first: %q, want no", body)
	}
	if code, _ := e.do(guestB, "GET", "/download", ""); code != http.StatusConflict {
		t.Fatalf("other guest /download: %d, want 409", code)
	}
	if _, body := e.do(guestA, "GET", "/currentsession", ""); body != id {
		t.Fatalf("named guest: %q, want %q", body, id)
	}
}

// The binding record is host-written; the guest's malware must not be
// able to post a second one naming some other machine.
func TestGuestCannotForgeTheHostsGuestRecord(t *testing.T) {
	e := newBindEnv(t)
	id, _ := e.st.Start()
	e.do(guestA, "GET", "/currentsession", "")
	// Every type the host writes itself: a forged "yara" or "samplefile"
	// would otherwise let the sample choose its own verdict, and a forged
	// "malconfig" would put addresses of its choosing into the IOC exports.
	for _, typ := range []string{"guest", "sample", "samplefile", "static", "yara", "capa", "malconfig", "ids", "httpdump", "dns", "drop"} {
		if code, _ := e.do(guestA, "POST", "/api/post/"+typ, `{"IP":"10.77.2.250"}`); code != http.StatusBadRequest {
			t.Fatalf("forged %s record: %d, want 400", typ, code)
		}
	}
	if evs, _ := e.st.Load(id); len(evs) != 1 {
		t.Fatalf("events = %+v, want only the host's record", evs)
	}
}
