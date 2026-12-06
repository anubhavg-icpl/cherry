// Tests for the web API at the HTTP boundary, using fakes for the VM, builder
// and classifier and a real session.Store in t.TempDir(). Each test is named
// for the bug it blocks.
package web

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/analysis"
	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/session"
)

const sid = "11111111-2222-3333-4444-555555555555"

type fakeVM struct {
	runs, shots, stops atomic.Int32
	offline            atomic.Bool   // the last Run asked for an offline run (#34)
	stopGate           chan struct{} // if set, Stop blocks until closed
	viewerGate         chan struct{}
	setupErr           error
	shotErr            func(call int32) error // if set, decides whether Screenshot call n fails
}

func (f *fakeVM) Setup(os, iso, ip string) (string, error) {
	if f.setupErr != nil {
		return "", f.setupErr
	}
	return "ok " + iso + " " + ip, nil
}
func (f *fakeVM) InstallRun(string) error    { return nil }
func (f *fakeVM) FinishInstall(string) error { return nil }
func (f *fakeVM) Run(_ string, off bool) error {
	f.runs.Add(1)
	f.offline.Store(off)
	return nil
}
func (f *fakeVM) Screenshot(string) ([]byte, error) {
	n := f.shots.Add(1)
	if f.shotErr != nil {
		if err := f.shotErr(n); err != nil {
			return nil, err
		}
	}
	return []byte("png"), nil
}
func (f *fakeVM) HostIP(string) string { return "10.0.0.1" }
func (f *fakeVM) Stop(string) error {
	f.stops.Add(1)
	if f.stopGate != nil {
		<-f.stopGate
	}
	return nil
}
func (f *fakeVM) LaunchViewer() error {
	if f.viewerGate != nil {
		<-f.viewerGate
	}
	return nil
}

type fakeBuilder struct {
	mu    sync.Mutex
	until int64
}

func (b *fakeBuilder) Build(_ []session.Event, until int64) analysis.View {
	b.mu.Lock()
	b.until = until
	b.mu.Unlock()
	return analysis.View{}
}

type fakeAI struct{ err error }

func (a fakeAI) Classify(context.Context, string) (bool, string, error) {
	return true, "because", a.err
}

type env struct {
	srv *Server
	vm  *fakeVM
	b   *fakeBuilder
	cfg config.Config
	st  *session.Store
}

func newEnv(t *testing.T, ai fakeAI) *env {
	t.Helper()
	cfg := config.Config{Root: t.TempDir()}
	e := &env{vm: &fakeVM{}, b: &fakeBuilder{}, cfg: cfg, st: session.NewStore(cfg.SessionsDir())}
	e.srv = New(Deps{Cfg: cfg, Store: e.st, VM: e.vm, Builder: e.b, AI: ai,
		InstallCommand: func(o, ip string) string { return "cmd " + o + " " + ip }})
	e.srv.screenshotEvery = 10 * time.Millisecond
	t.Cleanup(e.srv.Close)
	return e
}

func (e *env) do(req *http.Request) *httptest.ResponseRecorder {
	if req.Host == "example.com" { // httptest.NewRequest's default; the UI only answers on local addresses
		req.Host = "127.0.0.1:5006"
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	return rec
}

func (e *env) post(path, body string) *httptest.ResponseRecorder {
	return e.do(httptest.NewRequest("POST", path, strings.NewReader(body)))
}

func upload(t *testing.T, osName, filename string, content []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("os", osName) // order matters: os before sample
	fw, _ := mw.CreateFormFile("sample", filename)
	fw.Write(content)
	mw.Close()
	req := httptest.NewRequest("POST", "/api/run", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func TestStopDoesNotBlockOnViewer(t *testing.T) {
	e := newEnv(t, fakeAI{})
	e.vm.stopGate = make(chan struct{}) // VM.Stop hangs, like joining the vncviewer thread did
	e.vm.viewerGate = make(chan struct{})
	defer close(e.vm.stopGate)
	defer close(e.vm.viewerGate)
	if rec := e.do(upload(t, "win10", "a.zip", []byte("x"))); rec.Code != 200 {
		t.Fatalf("run: %d %s", rec.Code, rec.Body)
	}
	done := make(chan int)
	go func() { done <- e.post("/api/stop", `{"os":"win10"}`).Code }()
	select {
	case code := <-done:
		if code != 200 {
			t.Fatalf("stop code %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("/api/stop blocked on the VM")
	}
}

func TestRunRejectsNonZip(t *testing.T) {
	e := newEnv(t, fakeAI{})
	rec := e.do(upload(t, "win10", "evil.exe", []byte("MZ")))
	if rec.Code != 400 {
		t.Fatalf("got %d, want 400", rec.Code)
	}
	if _, err := os.Stat(e.cfg.CurrentZip()); err == nil {
		t.Fatal("non-zip upload was written to CurrentZip")
	}
	if e.vm.runs.Load() != 0 {
		t.Fatal("VM started for a rejected upload")
	}
	// a rejected run must not leave the server wedged as "busy"
	if rec := e.do(upload(t, "win10", "ok.zip", []byte("z"))); rec.Code != 200 {
		t.Fatalf("run after rejection: %d", rec.Code)
	}
}

func TestRunStreamsUploadToCurrentZip(t *testing.T) {
	e := newEnv(t, fakeAI{})
	payload := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB
	rec := e.do(upload(t, "win11", "s.zip", payload))
	if rec.Code != 200 {
		t.Fatalf("run: %d %s", rec.Code, rec.Body)
	}
	got, err := os.ReadFile(e.cfg.CurrentZip())
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("CurrentZip mismatch (err=%v, len=%d)", err, len(got))
	}
	var resp struct{ Session string }
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if id, active := e.st.Current(); id != resp.Session || !active {
		t.Fatalf("store current=%q active=%v, resp=%q", id, active, resp.Session)
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(e.cfg.CurrentZip()), "*.part"))
	if len(leftovers) != 0 {
		t.Fatalf("temp files left behind: %v", leftovers)
	}
}

func TestSecondRunWhileActiveIs409(t *testing.T) {
	e := newEnv(t, fakeAI{})
	if rec := e.do(upload(t, "win10", "a.zip", []byte("1"))); rec.Code != 200 {
		t.Fatalf("first run: %d", rec.Code)
	}
	if rec := e.do(upload(t, "win10", "b.zip", []byte("2"))); rec.Code != 409 {
		t.Fatalf("second run: %d, want 409", rec.Code)
	}
	if e.vm.runs.Load() != 1 {
		t.Fatalf("VM.Run called %d times", e.vm.runs.Load())
	}
	if b, _ := os.ReadFile(e.cfg.CurrentZip()); string(b) != "1" {
		t.Fatal("rejected second run overwrote the active sample")
	}
}

func TestUnknownOSRejected(t *testing.T) {
	e := newEnv(t, fakeAI{})
	for _, p := range []string{"/api/setup", "/api/install", "/api/finish", "/api/stop"} {
		if rec := e.post(p, `{"os":"win95"}`); rec.Code != 400 {
			t.Errorf("%s: got %d, want 400", p, rec.Code)
		}
	}
	if rec := e.do(upload(t, "../../etc", "a.zip", []byte("1"))); rec.Code != 400 {
		t.Errorf("run: got %d, want 400", rec.Code)
	}
	if e.vm.runs.Load() != 0 {
		t.Error("VM touched for an unknown OS")
	}
}

func TestAIErrorReturns502(t *testing.T) {
	e := newEnv(t, fakeAI{err: errors.New("ollama down")})
	rec := e.post("/api/ai", `{"summary":"x: y"}`)
	if rec.Code != 502 || !strings.Contains(rec.Body.String(), "ollama down") {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
}

// writeSession lays down a session file with the given event timestamps.
func writeSession(t *testing.T, e *env, tss ...int64) {
	t.Helper()
	os.MkdirAll(e.cfg.SessionsDir(), 0o755)
	var sb strings.Builder
	for _, ts := range tss {
		b, _ := json.Marshal(session.Event{TS: ts, Type: "proc", Data: json.RawMessage(`{}`)})
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(e.cfg.SessionsDir(), sid+".jsonl"), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestViewAtConvertsRelativeSecondsToCutoff(t *testing.T) {
	e := newEnv(t, fakeAI{})
	writeSession(t, e, 1_000_000, 1_003_000)
	get := func(q string) int {
		return e.do(httptest.NewRequest("GET", "/api/sessions/"+sid+"/view"+q, nil)).Code
	}
	// at=N covers the whole second N, matching the "+N s" labels on cards.
	if c := get("?at=5"); c != 200 || e.b.until != 1_005_999 {
		t.Fatalf("at=5: code %d until %d, want 1005999", c, e.b.until)
	}
	if c := get("?at=0"); c != 200 || e.b.until != 1_000_999 {
		t.Fatalf("at=0: code %d until %d, want 1000999 (all of second 0)", c, e.b.until)
	}
	if c := get(""); c != 200 || e.b.until != 0 {
		t.Fatalf("no at: code %d until %d, want 0 (all)", c, e.b.until)
	}
	if c := get("?at=-1"); c != 400 {
		t.Fatalf("negative at: %d", c)
	}
	if rec := e.do(httptest.NewRequest("GET", "/api/sessions/..%2f..%2fx/view", nil)); rec.Code != 400 && rec.Code != 404 {
		t.Fatalf("traversal id: %d", rec.Code)
	}
}

func TestScreenshotPicksNewestAtOrBefore(t *testing.T) {
	e := newEnv(t, fakeAI{})
	writeSession(t, e, 100_000)
	dir := e.cfg.ScreenshotsDir(sid)
	os.MkdirAll(dir, 0o755)
	for name, body := range map[string]string{"99000": "early", "101000": "a", "102500": "b", "104000": "c"} {
		os.WriteFile(filepath.Join(dir, name+".png"), []byte(body), 0o644)
	}
	get := func(q string) *httptest.ResponseRecorder {
		return e.do(httptest.NewRequest("GET", "/api/sessions/"+sid+"/screenshot"+q, nil))
	}
	if rec := get("?at=3"); rec.Code != 200 || rec.Body.String() != "b" {
		t.Fatalf("at=3: %d %q, want b", rec.Code, rec.Body)
	}
	if rec := get("?at=0"); rec.Body.String() != "early" { // cutoff = end of second 0 (100999); 101000 is after it
		t.Fatalf("at=0: %d %q, want early", rec.Code, rec.Body)
	}
	if rec := get(""); rec.Body.String() != "c" {
		t.Fatalf("no at: %q, want newest", rec.Body)
	}
	os.RemoveAll(dir)
	if rec := get("?at=3"); rec.Code != 404 {
		t.Fatalf("no screenshots: %d, want 404", rec.Code)
	}
}

func TestScreenshotLoopStopsOnStop(t *testing.T) {
	e := newEnv(t, fakeAI{})
	if rec := e.do(upload(t, "win10", "a.zip", []byte("1"))); rec.Code != 200 {
		t.Fatalf("run: %d", rec.Code)
	}
	deadline := time.Now().Add(2 * time.Second)
	for e.vm.shots.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if e.vm.shots.Load() < 2 {
		t.Fatal("loop never captured")
	}
	if rec := e.post("/api/stop", `{"os":"win10"}`); rec.Code != 200 {
		t.Fatalf("stop: %d", rec.Code)
	}
	time.Sleep(30 * time.Millisecond) // let any in-flight tick settle
	n := e.vm.shots.Load()
	time.Sleep(100 * time.Millisecond) // ten intervals
	if e.vm.shots.Load() != n {
		t.Fatalf("loop kept capturing after stop: %d -> %d", n, e.vm.shots.Load())
	}
	// and a fresh run is allowed again
	if rec := e.do(upload(t, "win10", "a.zip", []byte("1"))); rec.Code != 200 {
		t.Fatalf("rerun after stop: %d", rec.Code)
	}
}

func TestIndexIsServedAndInstallMessageHasCommand(t *testing.T) {
	e := newEnv(t, fakeAI{})
	if rec := e.do(httptest.NewRequest("GET", "/", nil)); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Cherry") {
		t.Fatalf("index: %d", rec.Code)
	}
	if rec := e.post("/api/install", `{"os":"linux-deb"}`); rec.Code != 200 ||
		!strings.Contains(rec.Body.String(), "Install Linux") || !strings.Contains(rec.Body.String(), "cmd linux-deb 10.0.0.1") {
		t.Fatalf("linux install: %d %s", rec.Code, rec.Body)
	}
	if rec := e.post("/api/install", `{"os":"macos"}`); rec.Code != 400 {
		t.Fatalf("unknown os: %d", rec.Code)
	}
	rec := e.post("/api/install", `{"os":"win10"}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "cmd win10 10.0.0.1") {
		t.Fatalf("install: %d %s", rec.Code, rec.Body)
	}
}

// Replay at 0s must have a screen: the first capture happens at Run, not one
// interval later (found by the browser e2e: short runs had no screenshot).
func TestFirstScreenshotIsTakenImmediatelyOnRun(t *testing.T) {
	e := newEnv(t, fakeAI{})
	e.srv.screenshotEvery = time.Hour
	if rec := e.do(upload(t, "win10", "a.zip", []byte("1"))); rec.Code != 200 {
		t.Fatalf("run: %d", rec.Code)
	}
	deadline := time.Now().Add(2 * time.Second)
	for e.vm.shots.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if e.vm.shots.Load() < 1 {
		t.Fatal("no screenshot until the first interval elapsed")
	}
}

// A page on another site can submit a form to 127.0.0.1:5006 (no CORS
// preflight for multipart). It must not be able to start a run (#12).
func TestCrossSiteRunRequestIsRejected(t *testing.T) {
	e := newEnv(t, fakeAI{})
	req := upload(t, "win10", "a.zip", []byte("1"))
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Origin", "https://evil.example")
	if rec := e.do(req); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site run: %d, want 403", rec.Code)
	}
	if e.vm.runs.Load() != 0 {
		t.Fatal("cross-site request started the VM")
	}
	same := upload(t, "win10", "a.zip", []byte("1"))
	same.Header.Set("Sec-Fetch-Site", "same-origin")
	if rec := e.do(same); rec.Code != 200 {
		t.Fatalf("same-origin run: %d, want 200", rec.Code)
	}
}

// DNS rebinding: evil.example resolves to 127.0.0.1, so the browser sees the
// requests as same-origin, but the Host header still names evil.example.
func TestReboundHostnameIsRefused(t *testing.T) {
	e := newEnv(t, fakeAI{})
	for host, want := range map[string]int{
		"evil.example:5006":   http.StatusMisdirectedRequest,
		"localhost.evil.test": http.StatusMisdirectedRequest,
		"127.0.0.1:5006":      200,
		"localhost:5006":      200,
		"[::1]:5006":          200,
	} {
		req := httptest.NewRequest("GET", "/api/state", nil)
		req.Host = host
		if rec := e.do(req); rec.Code != want {
			t.Errorf("Host %q: %d, want %d", host, rec.Code, want)
		}
	}
}

// Setup refuses to overwrite an installed disk; the analyst must see that
// reason, not a bare "500", or they cannot tell what to fix.
func TestSetupFailureTellsTheAnalystWhy(t *testing.T) {
	e := newEnv(t, fakeAI{})
	e.vm.setupErr = errors.New("disk /x/win10.qcow2 already exists; refusing to overwrite it")
	rec := e.post("/api/setup", `{"os":"win10","iso":"/i.iso","ip":"192.168.222.1"}`)
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), "already exists") {
		t.Fatalf("setup error: %d %s", rec.Code, rec.Body)
	}
}

// The OS name becomes libvirt names and file paths, so anything not in
// guestos must be refused before it reaches the VM layer, and the message
// must list what IS accepted, Linux guests included.
func TestUnknownGuestOSIsRefusedBeforeTheVMLayer(t *testing.T) {
	e := newEnv(t, fakeAI{})
	for _, os := range []string{"../win10", "win10 ", "Win10", "macos", ""} {
		rec := e.post("/api/setup", `{"os":"`+os+`","iso":"/i.iso"}`)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "linux-deb") {
			t.Errorf("os %q: %d %s", os, rec.Code, rec.Body)
		}
	}
	if rec := e.do(upload(t, "../win10", "a.zip", []byte("1"))); rec.Code != 400 || e.vm.runs.Load() != 0 {
		t.Fatalf("run with bad os: %d, runs %d", rec.Code, e.vm.runs.Load())
	}
	if rec := e.do(upload(t, "linux-rpm", "a.zip", []byte("1"))); rec.Code != 200 {
		t.Fatalf("linux-rpm run: %d %s", rec.Code, rec.Body)
	}
}

// uploadFor is upload with a run limit, in the field order the page sends.
func uploadFor(t *testing.T, osName, duration string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("os", osName)
	mw.WriteField("duration", duration)
	fw, _ := mw.CreateFormFile("sample", "s.zip")
	fw.Write([]byte("z"))
	mw.Close()
	req := httptest.NewRequest("POST", "/api/run", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

// #16: a run with a limit must power the VM off and close the session by
// itself, exactly as the Stop button does, so a forgotten sample does not
// keep running (and talking to the internet) indefinitely.
func TestRunStopsItselfWhenTimeIsUp(t *testing.T) {
	e := newEnv(t, fakeAI{})
	e.srv.unit = time.Millisecond // 30 "seconds" = 30 ms
	if rec := e.do(uploadFor(t, "win10", "30")); rec.Code != 200 {
		t.Fatalf("run: %d %s", rec.Code, rec.Body)
	}
	var st struct {
		Running   bool
		Remaining *int64 `json:"remaining_ms"`
	}
	json.Unmarshal(e.do(httptest.NewRequest("GET", "/api/state", nil)).Body.Bytes(), &st)
	if !st.Running || st.Remaining == nil || *st.Remaining > 30 {
		t.Fatalf("state while running: %+v", st)
	}
	eventually(t, "auto-stop", func() bool {
		_, active := e.st.Current()
		return e.vm.stops.Load() == 1 && !active
	})
	if rec := e.do(uploadFor(t, "win10", "0")); rec.Code != 200 {
		t.Fatalf("a new run after auto-stop: %d (busy flag not released?)", rec.Code)
	}
}

// Stop then run again: a timer callback of the first run that was already
// firing when Stop ran (time.Timer.Stop cannot recall it) must not stop the
// second run. stopRun(oldID) is exactly what that callback executes.
func TestStaleTimerNeverStopsALaterRun(t *testing.T) {
	e := newEnv(t, fakeAI{})
	e.srv.unit = time.Hour
	e.do(uploadFor(t, "win10", "30"))
	old, _ := e.st.Current()
	if rec := e.post("/api/stop", `{"os":"win10"}`); rec.Code != 200 {
		t.Fatalf("stop: %d", rec.Code)
	}
	e.do(uploadFor(t, "win10", "0"))
	if e.srv.stopRun(old) {
		t.Fatal("the first run's timer stopped the second run")
	}
	eventually(t, "the manual stop reaches the VM", func() bool { return e.vm.stops.Load() == 1 })
	time.Sleep(20 * time.Millisecond) // a wrong second stop would land here
	if _, active := e.st.Current(); !active || e.vm.stops.Load() != 1 {
		t.Fatalf("second run not running (stops=%d)", e.vm.stops.Load())
	}
}

// Extending moves the deadline, never past the cap, and needs a limited run.
func TestExtendMovesTheDeadlineWithinTheCap(t *testing.T) {
	e := newEnv(t, fakeAI{})
	at := time.Unix(1000, 0)
	e.srv.now = func() time.Time { return at }
	e.srv.unit = time.Hour // keep the real timer far away
	if rec := e.post("/api/extend", `{"seconds":60}`); rec.Code != 409 {
		t.Fatalf("extend with nothing running: %d", rec.Code)
	}
	e.do(uploadFor(t, "win10", "60"))
	remaining := func(rec *httptest.ResponseRecorder) int64 {
		var r struct {
			Remaining int64 `json:"remaining_ms"`
		}
		json.Unmarshal(rec.Body.Bytes(), &r)
		return r.Remaining
	}
	if got := remaining(e.post("/api/extend", `{"seconds":60}`)); got != (120 * time.Hour).Milliseconds() {
		t.Fatalf("after +60: %d", got)
	}
	if got := remaining(e.post("/api/extend", `{"seconds":1800}`)); got != (maxRunSecs * time.Hour).Milliseconds() {
		t.Fatalf("not capped: %d", got)
	}
	if rec := e.post("/api/extend", `{"seconds":0}`); rec.Code != 400 {
		t.Fatalf("zero extend: %d", rec.Code)
	}
}

// Out-of-range limits are refused before the VM starts.
func TestBadRunLimitIsRefusedBeforeTheVMStarts(t *testing.T) {
	e := newEnv(t, fakeAI{})
	for _, d := range []string{"5", "1801", "-1", "ten"} {
		if rec := e.do(uploadFor(t, "win10", d)); rec.Code != 400 {
			t.Errorf("duration %q: %d", d, rec.Code)
		}
	}
	if e.vm.runs.Load() != 0 {
		t.Fatal("VM started with a bad limit")
	}
}

// #23: without the capture firewall a sample must not run (the guest would
// have the LAN and nothing would be recorded); the page is told why.
func TestNoSampleRunsWithoutTheFirewall(t *testing.T) {
	e := newEnv(t, fakeAI{})
	fwErr := errors.New("the capture firewall is not applied: run `sudo cherry firewall`")
	e.srv.d.Firewall = func() error { return fwErr }
	rec := e.do(upload(t, "win11", "s.zip", []byte("z")))
	if rec.Code != http.StatusPreconditionFailed || !strings.Contains(rec.Body.String(), "sudo cherry firewall") {
		t.Fatalf("run: %d %s", rec.Code, rec.Body)
	}
	if e.vm.runs.Load() != 0 {
		t.Fatal("VM started without the firewall")
	}
	if _, err := os.Stat(e.cfg.CurrentZip()); !os.IsNotExist(err) {
		t.Fatal("sample was written although the run was refused")
	}
	var st struct {
		FirewallError string `json:"firewall_error"`
	}
	json.Unmarshal(e.do(httptest.NewRequest("GET", "/api/state", nil)).Body.Bytes(), &st)
	if st.FirewallError != fwErr.Error() {
		t.Fatalf("state: %+v", st)
	}
	fwErr = nil
	if rec := e.do(upload(t, "win11", "s.zip", []byte("z"))); rec.Code != 200 {
		t.Fatalf("run after applying: %d %s", rec.Code, rec.Body)
	}
}

func urlRun(t *testing.T, osName, u string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("os", osName)
	mw.WriteField("url", u)
	mw.Close()
	req := httptest.NewRequest("POST", "/api/run", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

// #19: a URL run serves the URL (and no stale zip) to the guest and records
// the URL as the run's sample; a bad URL is refused before the VM starts; a
// later file run removes the URL so it is not opened again.
func TestURLRunReplacesTheSampleAndIsValidated(t *testing.T) {
	e := newEnv(t, fakeAI{})
	os.MkdirAll(filepath.Dir(e.cfg.CurrentZip()), 0o755)
	os.WriteFile(e.cfg.CurrentZip(), []byte("stale"), 0o644)
	if rec := e.do(urlRun(t, "win11", "javascript:alert(1)")); rec.Code != 400 || e.vm.runs.Load() != 0 {
		t.Fatalf("bad url: %d %s (runs %d)", rec.Code, rec.Body, e.vm.runs.Load())
	}
	rec := e.do(urlRun(t, "win11", "https://phish.example/login"))
	if rec.Code != 200 {
		t.Fatalf("url run: %d %s", rec.Code, rec.Body)
	}
	if b, _ := os.ReadFile(e.cfg.CurrentURL()); string(b) != "https://phish.example/login" {
		t.Fatalf("current.url = %q", b)
	}
	if _, err := os.Stat(e.cfg.CurrentZip()); !os.IsNotExist(err) {
		t.Fatal("stale zip still served on a URL run")
	}
	var run struct{ Session string }
	json.Unmarshal(rec.Body.Bytes(), &run)
	evs, _ := e.st.Load(run.Session)
	if len(evs) != 1 || evs[0].Type != "sample" || !strings.Contains(string(evs[0].Data), `"url":"https://phish.example/login"`) {
		t.Fatalf("sample event: %+v", evs)
	}
	e.post("/api/stop", `{"os":"win11"}`)
	eventually(t, "the stop", func() bool { return e.vm.stops.Load() == 1 })
	if rec := e.do(upload(t, "win11", "s.zip", []byte("z"))); rec.Code != 200 {
		t.Fatalf("file run: %d", rec.Code)
	}
	if _, err := os.Stat(e.cfg.CurrentURL()); !os.IsNotExist(err) {
		t.Fatal("URL left over into a file run")
	}
}

// #34: the page's "offline" field reaches VM.Run, Offline() is true only
// while that run is going (the proxy and DNS recorder ask it), the session
// records it, and anything but 0 or 1 is refused before the VM is touched.
func TestOfflineRunIsPassedOnAndEndsWithTheRun(t *testing.T) {
	e := newEnv(t, fakeAI{})
	req := func(offline string) *http.Request {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		mw.WriteField("os", "linux-deb")
		mw.WriteField("duration", "0")
		mw.WriteField("offline", offline)
		fw, _ := mw.CreateFormFile("sample", "s.zip")
		fw.Write([]byte("z"))
		mw.Close()
		r := httptest.NewRequest("POST", "/api/run", &buf)
		r.Header.Set("Content-Type", mw.FormDataContentType())
		return r
	}
	if rec := e.do(req("yes")); rec.Code != 400 || e.vm.runs.Load() != 0 {
		t.Fatalf("bad offline value: %d, %d runs", rec.Code, e.vm.runs.Load())
	}
	rec := e.do(req("1"))
	if rec.Code != 200 || !e.vm.offline.Load() || !e.srv.Offline() {
		t.Fatalf("offline run: %d %s; VM offline %v, server offline %v", rec.Code, rec.Body, e.vm.offline.Load(), e.srv.Offline())
	}
	var run struct{ Session string }
	json.Unmarshal(rec.Body.Bytes(), &run)
	evs, _ := e.st.Load(run.Session)
	if len(evs) == 0 || evs[0].Type != "sample" || !strings.Contains(string(evs[0].Data), `"offline":true`) {
		t.Fatalf("session does not record the offline run: %+v", evs)
	}
	e.post("/api/stop", `{"os":"linux-deb"}`)
	if e.srv.Offline() {
		t.Fatal("still offline after Stop: the next online run's traffic would be faked")
	}
	if rec := e.do(req("0")); rec.Code != 200 || e.vm.offline.Load() || e.srv.Offline() {
		t.Fatalf("online run after an offline one: %d, VM offline %v", rec.Code, e.vm.offline.Load())
	}
}

// : "autorun" picks the entry the guest starts (the one program in the
// zip), records it in the session, and a later run without it removes the
// choice, so no guest ever starts an earlier run's file. An ambiguous zip
// or a bad name is refused before the VM is touched.
func TestAutorunPicksTheEntryAndNeverOutlivesItsRun(t *testing.T) {
	e := newEnv(t, fakeAI{})
	zipOf := func(names ...string) []byte {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		for _, n := range names {
			w, _ := zw.Create(n)
			w.Write([]byte("x"))
		}
		zw.Close()
		return b.Bytes()
	}
	req := func(autorun string, z []byte) *http.Request {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		mw.WriteField("os", "linux-deb")
		mw.WriteField("autorun", autorun)
		fw, _ := mw.CreateFormFile("sample", "s.zip")
		fw.Write(z)
		mw.Close()
		r := httptest.NewRequest("POST", "/api/run", &buf)
		r.Header.Set("Content-Type", mw.FormDataContentType())
		return r
	}
	for _, bad := range []struct {
		autorun string
		zip     []byte
	}{{"1", zipOf("a.exe", "b.exe")}, {"../evil.exe", zipOf("a.exe")}, {"missing.exe", zipOf("a.exe")}} {
		if rec := e.do(req(bad.autorun, bad.zip)); rec.Code != 400 || e.vm.runs.Load() != 0 {
			t.Fatalf("%q: %d %s, %d runs", bad.autorun, rec.Code, rec.Body, e.vm.runs.Load())
		}
	}
	rec := e.do(req("1", zipOf("docs/readme.txt", "docs/payload.exe")))
	if b, _ := os.ReadFile(e.cfg.CurrentAutorun()); rec.Code != 200 || string(b) != "docs/payload.exe" {
		t.Fatalf("autorun run: %d %s; autorun file %q", rec.Code, rec.Body, b)
	}
	var run struct{ Session string }
	json.Unmarshal(rec.Body.Bytes(), &run)
	evs, _ := e.st.Load(run.Session)
	if len(evs) == 0 || !strings.Contains(string(evs[0].Data), `"autorun":"docs/payload.exe"`) {
		t.Fatalf("session does not record the autorun: %+v", evs)
	}
	e.post("/api/stop", `{"os":"linux-deb"}`)
	if rec := e.do(req("0", zipOf("a.exe"))); rec.Code != 200 {
		t.Fatalf("manual run: %d", rec.Code)
	}
	if _, err := os.Stat(e.cfg.CurrentAutorun()); !os.IsNotExist(err) {
		t.Fatalf("a manual run still has the earlier run's autorun: %v", err)
	}
	e.post("/api/stop", `{"os":"linux-deb"}`)
	// A URL run opens its URL; an autorun field there must not start a file.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("os", "linux-deb")
	mw.WriteField("autorun", "1")
	mw.WriteField("url", "https://phish.example/")
	mw.Close()
	r := httptest.NewRequest("POST", "/api/run", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	if rec := e.do(r); rec.Code != 200 {
		t.Fatalf("url run: %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(e.cfg.CurrentAutorun()); !os.IsNotExist(err) {
		t.Fatalf("a URL run has an autorun file: %v", err)
	}
}

// Real lab run: the submitted AsyncRAT was never YARA-scanned (only guest
// drops were), so the run scored "none 0". A run with a sample stores each
// of its files in the session's drops (downloadable like a drop), records a
// "samplefile" event and hands the stored file to the scan hook, without
// holding up the run; a non-zip upload is one file under its upload name.
func TestRunStoresAndScansTheSubmittedSampleItself(t *testing.T) {
	e := newEnv(t, fakeAI{})
	type scan struct{ id, path, sum string }
	scans := make(chan scan, 8)
	e.srv.d.ScanFile = func(id, path, sum string) { scans <- scan{id, path, sum} }
	payload := []byte("MZ...AsyncRAT...")
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	zw.Create("docs/")
	w, _ := zw.Create("docs/asyncrat.exe")
	w.Write(payload)
	zw.Close()
	run := func(content []byte) string {
		rec := e.do(upload(t, "win10", "s.zip", content))
		if rec.Code != 200 {
			t.Fatalf("run: %d %s", rec.Code, rec.Body)
		}
		var r struct{ Session string }
		json.Unmarshal(rec.Body.Bytes(), &r)
		return r.Session
	}
	for _, c := range []struct {
		content []byte
		path    string
		stored  []byte
	}{{z.Bytes(), "docs/asyncrat.exe", payload}, {[]byte("not a zip"), "s.zip", []byte("not a zip")}} {
		id := run(c.content)
		var got scan
		select {
		case got = <-scans:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: never scanned", c.path)
		}
		h := sha256.Sum256(c.stored)
		sum := hex.EncodeToString(h[:])
		if b, _ := os.ReadFile(got.path); got.id != id || got.sum != sum || !bytes.Equal(b, c.stored) ||
			got.path != filepath.Join(e.cfg.DropsDir(id), sum) {
			t.Fatalf("%s: scanned %+v (content %q)", c.path, got, b)
		}
		evs, _ := e.st.Load(id)
		var sf []string
		for _, ev := range evs {
			if ev.Type == "samplefile" {
				sf = append(sf, string(ev.Data))
			}
		}
		want := `{"Path":"` + c.path + `","SHA256":"` + sum + `","Size":` + strconv.Itoa(len(c.stored)) + `}`
		if len(sf) != 1 || sf[0] != want {
			t.Fatalf("samplefile events %v, want %s", sf, want)
		}
		if rec := e.do(httptest.NewRequest("GET", "/api/sessions/"+id+"/drops/"+sum, nil)); rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), c.stored) {
			t.Fatalf("download: %d", rec.Code)
		}
		e.post("/api/stop", `{"os":"win10"}`)
	}
}
