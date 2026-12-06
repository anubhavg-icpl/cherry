package guestapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anubhavg-icpl/cherry/internal/session"
)

func newServer(t *testing.T) (*httptest.Server, *session.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st := session.NewStore(filepath.Join(dir, "sessions"))
	s := &Server{Store: st, AgentExe: filepath.Join(dir, "cherry-agent.exe"), AgentLinux: filepath.Join(dir, "cherry-agent-linux"), SampleZip: filepath.Join(dir, "current.zip"), RunURL: filepath.Join(dir, "current.url"), Autorun: filepath.Join(dir, "current.autorun"),
		CACert: []byte{0x30, 0x82}, InstallCommand: func(o, ip string) string { return "cmd " + o + " " + ip },
		DropsDir: func(id string) string { return filepath.Join(dir, "drops", id) }}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts, st, dir
}

// startClaimed starts a session and claims it for the test client
// (127.0.0.1) by polling /currentsession first, as the agent does.
func startClaimed(t *testing.T, ts *httptest.Server, st *session.Store) string {
	t.Helper()
	id, err := st.Start()
	if err != nil {
		t.Fatal(err)
	}
	if _, body := get(t, ts.URL+"/currentsession"); body != id {
		t.Fatalf("claim: /currentsession = %q, want %q", body, id)
	}
	return id
}

// fromGuest drops the host's "guest" binding record (session/guest.go).
func fromGuest(evs []session.Event) []session.Event {
	var out []session.Event
	for _, e := range evs {
		if e.Type != "guest" {
			out = append(out, e)
		}
	}
	return out
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// The agent compares the body with "no"; any trailing byte would read as a session id.
func TestCurrentSessionIsExactlyNoWhenInactive(t *testing.T) {
	ts, st, _ := newServer(t)
	if _, body := get(t, ts.URL+"/currentsession"); body != "no" {
		t.Fatalf("inactive body = %q, want exactly %q", body, "no")
	}
	id, _ := st.Start()
	if _, body := get(t, ts.URL+"/currentsession?x=1"); body != id {
		t.Fatalf("active body = %q, want %q", body, id)
	}
	if st.LastSeen().IsZero() {
		t.Fatal("currentsession must count as a guest keepalive")
	}
}

// The guest can only reach the host on the bridge IP it connected to, so the
// bootstrap must name that address, not a configured or stale one.
func TestInstallBootstrapNamesTheAddressTheGuestConnectedTo(t *testing.T) {
	ts, _, _ := newServer(t)
	_, body := get(t, ts.URL+"/install")
	if !strings.Contains(body, "cmd win10 127.0.0.1\n") || !strings.Contains(body, "cmd linux-deb 127.0.0.1\n") {
		t.Fatalf("install body = %q, want the Windows and the Linux command", body)
	}
}

// A Linux guest fetches /agent-linux; serving the Windows exe there (or
// nothing) leaves the guest with a binary it cannot run.
func TestEachGuestFamilyGetsItsOwnAgentBinary(t *testing.T) {
	ts, _, dir := newServer(t)
	if code, _ := get(t, ts.URL+"/agent-linux"); code != 404 {
		t.Fatalf("unbuilt Linux agent: %d, want 404", code)
	}
	os.WriteFile(filepath.Join(dir, "cherry-agent.exe"), []byte("MZwin"), 0o644)
	os.WriteFile(filepath.Join(dir, "cherry-agent-linux"), []byte("\x7fELFlinux"), 0o644)
	if _, b := get(t, ts.URL+"/agent-linux"); b != "\x7fELFlinux" {
		t.Fatalf("/agent-linux = %q", b)
	}
	if _, b := get(t, ts.URL+"/agent.exe"); b != "MZwin" {
		t.Fatalf("/agent.exe = %q", b)
	}
}

// Before `just build` there is no agent; the guest must get a clear 404, not a 500.
func TestAgentExeMissingIs404ThenServed(t *testing.T) {
	ts, _, dir := newServer(t)
	if code, _ := get(t, ts.URL+"/agent.exe"); code != http.StatusNotFound {
		t.Fatalf("status = %d", code)
	}
	os.WriteFile(filepath.Join(dir, "cherry-agent.exe"), []byte("MZ\x90"), 0o644)
	if code, body := get(t, ts.URL+"/agent.exe"); code != 200 || body != "MZ\x90" {
		t.Fatalf("got %d %q", code, body)
	}
}

// Python appended events keyed by unix seconds and lost any two in the same second.
func TestTwoPostsInSameSecondAreBothKept(t *testing.T) {
	ts, st, _ := newServer(t)
	id := startClaimed(t, ts, st)
	for _, body := range []string{`{"a":1}`, `[{"b":2}]`} {
		res, err := http.Post(ts.URL+"/api/post/net", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if string(b) != "Data received" {
			t.Fatalf("reply = %q", b)
		}
	}
	evs, err := st.Load(id)
	evs = fromGuest(evs)
	if err != nil || len(evs) != 2 || evs[0].Type != "net" {
		t.Fatalf("events = %+v, err %v", evs, err)
	}
}

// Malware in the guest can forge agent posts. After Stop, the stopped
// session's record must not change, and nothing may land before a Start.
func TestPostOutsideAnActiveSessionDoesNotAlterAnyRecord(t *testing.T) {
	ts, st, _ := newServer(t)
	post := func() int {
		res, err := http.Post(ts.URL+"/api/post/reg", "application/json", strings.NewReader(`{"forged":true}`))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if code := post(); code != http.StatusConflict {
		t.Fatalf("post before any session: %d, want 409", code)
	}
	id := startClaimed(t, ts, st)
	if code := post(); code != 200 {
		t.Fatalf("post during session: %d", code)
	}
	st.Stop()
	if code := post(); code != http.StatusConflict {
		t.Fatalf("post after stop: %d, want 409", code)
	}
	if evs, _ := st.Load(id); len(fromGuest(evs)) != 1 {
		t.Fatalf("stopped session has %d events, want 1", len(evs))
	}
	if st.LastSeen().IsZero() {
		t.Fatal("a refused post must still count as a guest keepalive")
	}
}

// The guest fetches the CA to trust the capture proxy; an HTML error page or
// an empty body here would be installed as (or break) the guest's trust anchor.
func TestCACertIsServedAsDERAnd404WhenAbsent(t *testing.T) {
	ts, _, _ := newServer(t)
	res, err := http.Get(ts.URL + "/ca.cer")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/pkix-cert" || string(b) != "\x30\x82" {
		t.Fatalf("ca.cer: %d %q %x", res.StatusCode, res.Header.Get("Content-Type"), b)
	}
	none := httptest.NewServer((&Server{Store: session.NewStore(t.TempDir())}).Handler())
	defer none.Close()
	if code, _ := get(t, none.URL+"/ca.cer"); code != 404 {
		t.Fatalf("no CA configured: %d, want 404", code)
	}
}

// Python crashed the handler thread (no reply) on bad JSON.
func TestInvalidJSONPostIs400NotACrash(t *testing.T) {
	ts, st, _ := newServer(t)
	startClaimed(t, ts, st)
	res, err := http.Post(ts.URL+"/api/post/net", "application/json", strings.NewReader("{nope"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", res.StatusCode)
	}
}

// Python returned a 500 traceback when no sample had been uploaded yet.
func TestDownloadWithoutSampleIs404AndServesZipAfterUpload(t *testing.T) {
	ts, _, dir := newServer(t)
	if code, _ := get(t, ts.URL+"/download"); code != http.StatusNotFound {
		t.Fatalf("status = %d", code)
	}
	os.WriteFile(filepath.Join(dir, "current.zip"), []byte("PK\x03\x04zip"), 0o644)
	if code, body := get(t, ts.URL+"/download"); code != 200 || body != "PK\x03\x04zip" {
		t.Fatalf("got %d %q", code, body)
	}
}

// #19: the run's URL is served only during an active session (a guest
// polling between runs must not reopen the last URL) and 404s on file runs.
func TestRunURLIsServedOnlyDuringAURLRun(t *testing.T) {
	ts, st, dir := newServer(t)
	os.WriteFile(filepath.Join(dir, "current.url"), []byte("https://phish.example/"), 0o644)
	if code, _ := get(t, ts.URL+"/url"); code != 404 {
		t.Fatalf("no session: %d", code)
	}
	st.Start()
	if code, body := get(t, ts.URL+"/url"); code != 200 || body != "https://phish.example/" {
		t.Fatalf("url run: %d %q", code, body)
	}
	os.Remove(filepath.Join(dir, "current.url"))
	if code, _ := get(t, ts.URL+"/url"); code != 404 {
		t.Fatalf("file run: %d", code)
	}
}

// The entry to start is served only during a session: a guest polling
// between runs must never start the last run's sample again.
func TestAutorunIsServedOnlyDuringASession(t *testing.T) {
	ts, st, dir := newServer(t)
	os.WriteFile(filepath.Join(dir, "current.autorun"), []byte("payload.exe"), 0o644)
	if code, _ := get(t, ts.URL+"/autorun"); code != 404 {
		t.Fatalf("no session: %d", code)
	}
	startClaimed(t, ts, st)
	if code, body := get(t, ts.URL+"/autorun"); code != 200 || body != "payload.exe" {
		t.Fatalf("autorun: %d %q", code, body)
	}
}
