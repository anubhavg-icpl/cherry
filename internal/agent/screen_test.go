package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/rfb"
)

// fastScreenTiming shortens the agent side's waits for one test.
func fastScreenTiming(t *testing.T) {
	t.Helper()
	r, m, rs, rM, sr := screenReadyWithin, screenRetryMin, screenRestartMin, screenRetryMax, screenRestartMax
	screenReadyWithin, screenRetryMin, screenRetryMax = 2*time.Second, 2*time.Millisecond, 10*time.Millisecond
	screenRestartMin, screenRestartMax = 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() {
		screenReadyWithin, screenRetryMin, screenRestartMin, screenRetryMax, screenRestartMax = r, m, rs, rM, sr
	})
}

// fakeScreen is a started screen server the test drives from outside: it
// "prints" lines on events and "exits" by closing them.
type fakeScreen struct {
	pid     uint32
	spec    ScreenSpec
	events  chan string
	stopped atomic.Bool
	once    sync.Once
}

func (f *fakeScreen) PID() uint32           { return f.pid }
func (f *fakeScreen) Events() <-chan string { return f.events }
func (f *fakeScreen) Stop()                 { f.stopped.Store(true); f.exit() }
func (f *fakeScreen) exit()                 { f.once.Do(func() { close(f.events) }) }

// screenRig is an agent whose screen helper is a fakeScreen.
type screenRig struct {
	host    *fakeHost
	started chan *fakeScreen
	agent   *Agent
	stop    func()
}

func newScreenRig(t *testing.T, tweak func(*Config)) *screenRig {
	t.Helper()
	fastScreenTiming(t)
	r := &screenRig{host: newHost(t, makeZip(t, map[string]string{"a.txt": "x"})), started: make(chan *fakeScreen, 8)}
	var pids atomic.Uint32
	pids.Store(700)
	cfg := Config{BaseURL: r.host.srv.URL, Dest: filepath.Join(t.TempDir(), "d"),
		Sources:  Sources{Procs: &fakeSrc{}, Net: &fakeSrc{}, Reg: &fakeSrc{}},
		PollIdle: 5 * time.Millisecond, PollActive: 5 * time.Millisecond, TreeEvery: time.Hour, SniffEvery: time.Hour, Logf: t.Logf,
		Screen: func(spec ScreenSpec, hide func(uint32)) (ScreenHelper, error) {
			f := &fakeScreen{pid: pids.Add(1), spec: spec, events: make(chan string, 16)}
			hide(f.pid)
			r.started <- f
			return f, nil
		}}
	if tweak != nil {
		tweak(&cfg)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.agent = a
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	r.stop = func() { cancel(); <-done }
	t.Cleanup(r.stop)
	return r
}

func (r *screenRig) next(t *testing.T) *fakeScreen {
	t.Helper()
	select {
	case f := <-r.started:
		return f
	case <-time.After(3 * time.Second):
		t.Fatal("no screen server was started")
		return nil
	}
}

func (r *screenRig) reports() (out []string) {
	r.host.mu.Lock()
	defer r.host.mu.Unlock()
	for _, b := range r.host.screens {
		var m struct{ Password string }
		json.Unmarshal(b, &m)
		out = append(out, m.Password)
	}
	return out
}

// The host dials the guest the moment the password is known, so a password
// reported before the server listens turns the first Screen tab click into
// "connection refused". The helper says "ready" when it listens; the report
// follows, and carries the password the helper was started with.
func TestScreenPasswordIsReportedOnlyOnceTheServerIsListening(t *testing.T) {
	r := newScreenRig(t, nil)
	r.host.session.Store("s1")
	f := r.next(t)
	time.Sleep(60 * time.Millisecond)
	if got := r.reports(); len(got) != 0 {
		t.Fatalf("reported %q before the server was listening", got)
	}
	f.events <- "ready"
	waitFor(t, "the password to be reported", func() bool { return len(r.reports()) > 0 })
	if got := r.reports(); len(got) != 1 || got[0] != f.spec.Password {
		t.Fatalf("reported %q, the server was started with %q", got, f.spec.Password)
	}
	if !printablePassword(f.spec.Password) || len(f.spec.Password) != 8 {
		t.Fatalf("password %q: want 8 printable ASCII characters", f.spec.Password)
	}
	if want := net.JoinHostPort("127.0.0.1", strconv.Itoa(config.ScreenPort)); f.spec.Listen != want {
		t.Fatalf("listen %q, want the guest's address on the screen port %q", f.spec.Listen, want)
	}
}

// A helper that dies is replaced, and the replacement has a NEW password the
// host is told: the old one went with the old process.
func TestScreenServerRestartGetsAFreshPasswordAndIsReportedAgain(t *testing.T) {
	r := newScreenRig(t, nil)
	r.host.session.Store("s1")
	first := r.next(t)
	first.events <- "ready"
	waitFor(t, "the first report", func() bool { return len(r.reports()) == 1 })
	first.exit() // crashed
	second := r.next(t)
	second.events <- "ready"
	waitFor(t, "the second report", func() bool { return len(r.reports()) == 2 })
	got := r.reports()
	if got[0] == got[1] || got[1] != second.spec.Password || got[0] != first.spec.Password {
		t.Fatalf("reports %q; first helper %q, second %q", got, first.spec.Password, second.spec.Password)
	}
	if r.agent.hidden.has(first.pid) {
		t.Fatal("the dead helper's PID is still hidden: a sample reusing it would vanish from the report")
	}
	if !r.agent.hidden.has(second.pid) {
		t.Fatal("the running helper's PID is not hidden: its mouse and screen traffic would read as the sample's")
	}
}

// The screen server is the session's: it is stopped, and unhidden, when the
// host ends the run, so nothing keeps serving a finished analysis.
func TestScreenServerStopsWithTheSession(t *testing.T) {
	r := newScreenRig(t, nil)
	r.host.session.Store("s1")
	f := r.next(t)
	f.events <- "ready"
	if f.stopped.Load() {
		t.Fatal("stopped while the session runs")
	}
	r.host.session.Store("no")
	waitFor(t, "the helper to be stopped", f.stopped.Load)
	waitFor(t, "its PID to be unhidden", func() bool { return !r.agent.hidden.has(f.pid) })
}

// A server that never says ready is not left holding the port with a
// password nobody was told: it is killed and started again.
func TestScreenServerThatNeverGetsReadyIsRestarted(t *testing.T) {
	r := newScreenRig(t, nil)
	screenReadyWithin = 30 * time.Millisecond
	r.host.session.Store("s1")
	first := r.next(t)
	second := r.next(t)
	if !first.stopped.Load() || second.spec.Password == first.spec.Password {
		t.Fatalf("first stopped %v, passwords %q %q", first.stopped.Load(), first.spec.Password, second.spec.Password)
	}
	if got := r.reports(); len(got) != 0 {
		t.Fatalf("reported %q for servers that never listened", got)
	}
}

// The host answers 409 until it has bound this guest to the run, and is
// briefly absent when it restarts: the report retries. 400 is the host
// refusing the password itself: retrying cannot fix that.
func TestScreenReportRetriesUntilTheHostTakesItAndStopsOnARefusal(t *testing.T) {
	r := newScreenRig(t, nil)
	r.host.screenSt.Store(http.StatusConflict)
	r.host.session.Store("s1")
	f := r.next(t)
	f.events <- "ready"
	waitFor(t, "retries", func() bool { return len(r.reports()) >= 3 })
	r.host.screenSt.Store(0)
	waitFor(t, "the accepted report", func() bool {
		r.host.mu.Lock()
		n := len(r.host.screens)
		r.host.mu.Unlock()
		time.Sleep(30 * time.Millisecond)
		r.host.mu.Lock()
		defer r.host.mu.Unlock()
		return n == len(r.host.screens) // no more posts: the last one was accepted
	})
	for _, p := range r.reports() {
		if p != f.spec.Password {
			t.Fatalf("a retry carried %q, not the helper's password %q", p, f.spec.Password)
		}
	}

	r2 := newScreenRig(t, nil)
	r2.host.screenSt.Store(http.StatusBadRequest)
	r2.host.session.Store("s2")
	g := r2.next(t)
	g.events <- "ready"
	waitFor(t, "the refused report", func() bool { return len(r2.reports()) >= 1 })
	time.Sleep(80 * time.Millisecond)
	if n := len(r2.reports()); n != 1 {
		t.Fatalf("%d reports after a 400: the agent keeps pushing a password the host refuses", n)
	}
}

// yieldingHelper is a simulated user that counts how often it was told the
// analyst is at the desktop.
type yieldingHelper struct {
	fakeHelper
	yields atomic.Int32
}

func (y *yieldingHelper) Yield() { y.yields.Add(1) }

// The simulated user and the analyst share one desktop. The screen server
// sees every input the analyst makes; the agent passes that on, which is how
// typing (no cursor movement) makes the simulated user stand aside.
func TestAnalystInputOnTheScreenReachesTheSimulatedUser(t *testing.T) {
	human := &yieldingHelper{fakeHelper: fakeHelper{pid: 900}}
	r := newScreenRig(t, func(c *Config) {
		c.StartSample = func(string, string) error { return nil }
		c.Human = func(string, time.Duration, func(uint32)) (HumanHelper, error) { return human, nil }
		c.DumpDir = t.TempDir()
		c.MemdumpAt, c.MemdumpEarly = []time.Duration{time.Hour}, []time.Duration{time.Hour}
		c.DumpMemory = func(uint32, string, io.Writer, int64) (int, error) { return 0, errors.New("not in this test") }
	})
	r.host.mu.Lock()
	r.host.autorun = "a.txt"
	r.host.mu.Unlock()
	r.host.session.Store("s1")
	f := r.next(t)
	f.events <- "ready"
	waitFor(t, "the simulated user to start", func() bool {
		r.agent.humanMu.Lock()
		defer r.agent.humanMu.Unlock()
		return r.agent.human != nil
	})
	if n := human.yields.Load(); n != 0 {
		t.Fatalf("told to yield %d times before the analyst did anything", n)
	}
	f.events <- "input"
	waitFor(t, "the analyst's input to reach the simulated user", func() bool { return human.yields.Load() >= 1 })
}

// A guest that runs a VNC server of its own (a Linux desktop image) only has
// its password reported, from the file the image keeps it in.
func TestScreenPasswordFileIsReportedAndNeverLogged(t *testing.T) {
	const secret = "Zq7!hunter2"
	pwFile := filepath.Join(t.TempDir(), "vnc-password")
	if err := os.WriteFile(pwFile, []byte(secret+"\nsecond line is ignored\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logs []string
	var r *screenRig
	r = newScreenRig(t, func(c *Config) {
		c.Screen = nil
		c.ScreenPasswordFile = pwFile
		c.Logf = func(f string, a ...any) { mu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); mu.Unlock() }
	})
	r.host.session.Store("s1")
	waitFor(t, "the password to be reported", func() bool { return len(r.reports()) > 0 })
	if got := r.reports(); got[0] != secret {
		t.Fatalf("reported %q, want the first line of the file", got[0])
	}
	select {
	case f := <-r.started:
		t.Fatalf("started a built-in screen server (pid %d) on an image that has its own", f.pid)
	case <-time.After(50 * time.Millisecond):
	}
	mu.Lock()
	defer mu.Unlock()
	for _, l := range logs {
		if strings.Contains(l, secret) {
			t.Fatalf("the password reached the agent log: %q", l)
		}
	}
}

// A password file the host would refuse is a misconfigured image: the agent
// says so in its log (without echoing the file) and reports nothing.
func TestScreenPasswordFileThatIsNotAPasswordIsRefusedWithoutEchoingIt(t *testing.T) {
	const secret = "not a password"
	pwFile := filepath.Join(t.TempDir(), "vnc-password")
	os.WriteFile(pwFile, []byte(secret+"\n"), 0o600)
	var mu sync.Mutex
	var logs []string
	r := newScreenRig(t, func(c *Config) {
		c.Screen = nil
		c.ScreenPasswordFile = pwFile
		c.Logf = func(f string, a ...any) {
			mu.Lock()
			defer mu.Unlock()
			logs = append(logs, fmt.Sprintf(f, a...))
		}
	})
	r.host.session.Store("s1")
	waitFor(t, "the complaint", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.ContainsFunc(logs, func(l string) bool { return strings.Contains(l, "printable ASCII") })
	})
	if got := r.reports(); len(got) != 0 {
		t.Fatalf("reported %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, l := range logs {
		if strings.Contains(l, secret) {
			t.Fatalf("the file's contents reached the log: %q", l)
		}
	}
}

// The password is the only lock between a neighbour on the guest subnet and
// the analyst's mouse. The agent's log is a file the sample's own user can
// read and the analyst pastes into issues: whichever way the supervision logs
// (starting, retrying a report the host is not ready for, the host refusing
// it, text relayed from the helper), no line carries the password.
func TestScreenPasswordIsNeverInTheAgentsLog(t *testing.T) {
	var mu sync.Mutex
	var logs []string
	r := newScreenRig(t, func(c *Config) {
		c.Logf = func(f string, a ...any) { mu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); mu.Unlock() }
	})
	r.host.screenSt.Store(http.StatusConflict) // not bound yet: the retry path logs
	r.host.session.Store("s1")
	f := r.next(t)
	f.events <- "ready"
	waitFor(t, "retries", func() bool { return len(r.reports()) >= 2 })
	f.events <- "screen: a client was turned away" // helper text is relayed verbatim
	r.host.screenSt.Store(http.StatusBadRequest)   // the refusal path logs too
	waitFor(t, "the host's refusal to be logged", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.ContainsFunc(logs, func(l string) bool { return strings.Contains(l, "refused the screen password") })
	})
	mu.Lock()
	defer mu.Unlock()
	if len(logs) < 3 {
		t.Fatalf("only %d log lines; the paths this test is about did not run: %q", len(logs), logs)
	}
	for _, l := range logs {
		if strings.Contains(l, f.spec.Password) {
			t.Fatalf("the screen password reached the agent log: %q", l)
		}
	}
}

// libvirt guests have a hypervisor console: an agent installed without a
// screen option opens no port and tells the host nothing.
func TestAgentWithoutAScreenOptionServesAndReportsNothing(t *testing.T) {
	r := newScreenRig(t, func(c *Config) { c.Screen = nil })
	r.host.session.Store("s1")
	time.Sleep(150 * time.Millisecond)
	if got := r.reports(); len(got) != 0 {
		t.Fatalf("reported %q without being asked to serve a screen", got)
	}
	select {
	case f := <-r.started:
		t.Fatalf("started a screen server (pid %d)", f.pid)
	default:
	}
}

// === the password ===

// Passwords come from crypto/rand over the whole printable set: a key space
// narrowed by a biased or truncated alphabet is a weaker lock on the
// analyst's desktop, and VNC's DES makes the lock weak enough already.
func TestScreenPasswordsAreRandomPrintableAndSpreadEvenlyOverTheAlphabet(t *testing.T) {
	counts := map[byte]int{}
	pws := map[string]bool{}
	for range 4000 {
		pw, err := newScreenPassword()
		if err != nil {
			t.Fatal(err)
		}
		if len(pw) != screenPasswordLen || !printablePassword(pw) {
			t.Fatalf("password %q", pw)
		}
		if pws[pw] {
			t.Fatalf("password %q drawn twice in 4000 draws", pw)
		}
		pws[pw] = true
		for i := 0; i < len(pw); i++ {
			counts[pw[i]]++
		}
	}
	if len(counts) != len(passwordAlphabet) {
		t.Fatalf("%d of %d characters ever drawn in 32000 draws", len(counts), len(passwordAlphabet))
	}
	// 256 = 2*94 + 68, so a byte taken modulo 94 instead of rejection-sampled
	// favours the first 68 characters, 3/256 against 2/256 each: a ratio of
	// 1.5 that 32000 draws show beyond doubt (an even draw lands within a few
	// percent of 1.0).
	var first, rest float64
	favoured := 256 % len(passwordAlphabet)
	for i := 0; i < len(passwordAlphabet); i++ {
		if c := float64(counts[passwordAlphabet[i]]); i < favoured {
			first += c / float64(favoured)
		} else {
			rest += c / float64(len(passwordAlphabet)-favoured)
		}
	}
	if ratio := first / rest; ratio < 0.9 || ratio > 1.1 {
		t.Fatalf("the first %d characters turn up %.2fx as often as the rest: the draw is biased", favoured, ratio)
	}
}

// === the helper ===

// deskBackend is the screen and input a test hands the helper.
type deskBackend struct {
	mu   sync.Mutex
	evs  []string
	once sync.Once
}

func (d *deskBackend) Capture([]byte) (rfb.Frame, error) {
	pix := make([]byte, 4*16*8)
	pix[0], pix[1], pix[2] = 9, 8, 7
	return rfb.Frame{W: 16, H: 8, Pix: pix}, nil
}
func (d *deskBackend) Pointer(x, y int, b uint8) {
	d.rec("ptr " + strconv.Itoa(x) + " " + strconv.Itoa(y) + " " + strconv.Itoa(int(b)))
}
func (d *deskBackend) Key(sym uint32, down bool) {
	d.rec("key " + strconv.Itoa(int(sym%10000)) + map[bool]string{true: " down", false: " up"}[down])
}
func (d *deskBackend) rec(s string)   { d.mu.Lock(); d.evs = append(d.evs, s); d.mu.Unlock() }
func (d *deskBackend) seen() []string { d.mu.Lock(); defer d.mu.Unlock(); return slices.Clone(d.evs) }

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// helperRun is serveScreenHelper with pipes: stdin is what the agent writes,
// lines is what the agent would read.
type helperRun struct {
	stdin  *io.PipeWriter
	lines  chan string
	done   chan error
	listen string
	desk   *deskBackend

	mu  sync.Mutex
	all []string // every line it printed: the agent logs the ones it does not act on
}

func (h *helperRun) printed() []string { h.mu.Lock(); defer h.mu.Unlock(); return slices.Clone(h.all) }

func runHelper(t *testing.T, listen string) *helperRun {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	h := &helperRun{stdin: inW, lines: make(chan string, 64), done: make(chan error, 1), listen: listen, desk: &deskBackend{}}
	go func() {
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			h.mu.Lock()
			h.all = append(h.all, sc.Text())
			h.mu.Unlock()
			h.lines <- sc.Text()
		}
	}()
	go func() {
		err := serveScreenHelper(context.Background(), inR, outW, listen, func() (rfb.FrameSource, rfb.InputSink, error) { return h.desk, h.desk, nil })
		outW.Close()
		h.done <- err
	}()
	t.Cleanup(func() { inW.Close() })
	return h
}

func (h *helperRun) line(t *testing.T, want string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case l := <-h.lines:
			if l == want {
				return
			}
		case <-deadline:
			t.Fatalf("no %q line from the helper", want)
		}
	}
}

// The agent starts the helper with a password on stdin and the guest's
// address; a client with that password sees the guest's screen and its input
// reaches the guest; every input is announced so the simulated user can step
// aside; a client with another password gets nothing.
func TestScreenHelperServesTheAgentsPasswordAndAnnouncesInput(t *testing.T) {
	addr := freeAddr(t)
	h := runHelper(t, addr)
	if _, err := io.WriteString(h.stdin, "Ab3$xY9?\n"); err != nil {
		t.Fatal(err)
	}
	h.line(t, "ready")

	bad, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rfb.Open(bad, "wrong-pw"); !errors.Is(err, rfb.ErrAuthFailed) {
		t.Fatalf("a client with another password: %v, want ErrAuthFailed", err)
	}
	bad.Close()
	if evs := h.desk.seen(); len(evs) != 0 {
		t.Fatalf("input from a client that failed authentication: %v", evs)
	}

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	in, err := rfb.Open(c, "Ab3$xY9?")
	if err != nil {
		t.Fatal(err)
	}
	if in.W != 16 || in.H != 8 {
		t.Fatalf("screen %dx%d, want the backend's 16x8", in.W, in.H)
	}
	if _, err := c.Write([]byte{5, 1, 0, 3, 0, 4}); err != nil { // PointerEvent: left button at (3, 4)
		t.Fatal(err)
	}
	h.line(t, "input")
	waitFor(t, "the pointer event to be injected", func() bool { return slices.Contains(h.desk.seen(), "ptr 3 4 1") })

	h.stdin.Close() // the agent ended the session
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatalf("exit: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the helper outlived its stdin pipe")
	}
	if _, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
		t.Fatal("the port is still open after the helper exited")
	}
	// What the helper prints reaches the agent's log, the session's password
	// and a stranger's guess alike (the failed client above) stay out of it.
	for _, l := range h.printed() {
		if strings.Contains(l, "Ab3$xY9?") || strings.Contains(l, "wrong-pw") {
			t.Errorf("the helper printed a password: %q", l)
		}
	}
}

// A hostname, a wildcard or no port would put the desktop on interfaces the
// isolation never considered: the helper refuses before it opens anything.
func TestScreenHelperRefusesToListenOnEveryInterface(t *testing.T) {
	for _, listen := range []string{"0.0.0.0:5900", "[::]:5900", ":5900", "guest.example:5900", "127.0.0.1:0", "127.0.0.1", ""} {
		called := false
		err := serveScreenHelper(context.Background(), strings.NewReader("pw\n"), io.Discard, listen,
			func() (rfb.FrameSource, rfb.InputSink, error) {
				called = true
				return nil, nil, errors.New("unreachable")
			})
		if err == nil || called {
			t.Errorf("-listen %q: err %v, backend started %v", listen, err, called)
		}
	}
}

// The password is the helper's only secret: one printable line or nothing.
func TestScreenHelperRefusesAMissingOrMalformedPassword(t *testing.T) {
	for name, stdin := range map[string]string{
		"empty stdin": "", "blank line": "\n", "space": "has space\n", "control byte": "pw\x01\n",
		"too long": strings.Repeat("a", 65) + "\n", "no newline": "pw",
	} {
		err := serveScreenHelper(context.Background(), strings.NewReader(stdin), io.Discard, "127.0.0.1:5900",
			func() (rfb.FrameSource, rfb.InputSink, error) { return &deskBackend{}, &deskBackend{}, nil })
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "has space") {
			t.Errorf("%s: the error echoes the password: %v", name, err)
		}
	}
}

// Log text can come from a client (an error string). It must never become one
// of the protocol lines the agent acts on.
func TestHelperLogTextCannotPoseAsProtocolLines(t *testing.T) {
	var b strings.Builder
	w := &lineWriter{w: &b}
	w.line("screen: bad client said\nready\ninput\n")
	if got := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n"); len(got) != 1 || got[0] == "ready" || got[0] == "input" {
		t.Fatalf("output %q", b.String())
	}
}

// syncBuf stands in for the helper's stdout: written by the announcer's
// goroutine, read by the test.
type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// probeSink is an input sink that runs a callback on each pointer event.
type probeSink struct{ onPointer func() }

func (p probeSink) Pointer(int, int, uint8) { p.onPointer() }
func (probeSink) Key(uint32, bool)          {}

// The simulated user must already be standing aside when the analyst's first
// event lands, or it makes one more move on top of it: the announcement leaves
// before the injection, which the sink below can only see if it does.
func TestInputIsAnnouncedBeforeItIsInjected(t *testing.T) {
	var out syncBuf
	ann := newAnnouncer(&lineWriter{w: &out})
	defer ann.stop()
	var announced atomic.Bool
	s := announcing{probeSink{func() {
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			if strings.Contains(out.String(), "input\n") {
				announced.Store(true)
				return
			}
		}
	}}, ann}
	s.Pointer(1, 2, 0)
	if !announced.Load() {
		t.Fatal("the pointer event was injected before the helper announced it")
	}
}

// An agent that stopped reading the pipe must not freeze the analyst's mouse:
// the announcement is written from its own goroutine and dropped when it
// cannot go out.
func TestAnAgentThatStopsReadingNeverStallsInjection(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	ann := newAnnouncer(&lineWriter{w: stuckWriter{release}})
	defer ann.stop()
	var n atomic.Int32
	s := announcing{probeSink{func() { n.Add(1) }}, ann}
	done := make(chan struct{})
	go func() {
		s.Pointer(1, 1, 0)
		time.Sleep(300 * time.Millisecond) // past the rate limit, so a second announcement is due
		s.Pointer(2, 2, 0)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("input stalled behind a pipe nobody reads: %d of 2 events injected", n.Load())
	}
}

type stuckWriter struct{ release chan struct{} }

func (s stuckWriter) Write(p []byte) (int, error) { <-s.release; return len(p), nil }

// A drag is hundreds of events a second; the agent hears of it at most four
// times a second.
func TestInputAnnouncementsAreRateLimited(t *testing.T) {
	var out syncBuf
	ann := newAnnouncer(&lineWriter{w: &out})
	defer ann.stop()
	s := announcing{probeSink{func() {}}, ann}
	for i := range 300 { // a drag: an event every 2 ms for 0.6 s
		s.Pointer(i, i, 0)
		time.Sleep(2 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if n := strings.Count(out.String(), "input\n"); n < 1 || n > 5 {
		t.Fatalf("%d announcements for 300 events over 0.6 s, want about 3 (at most four a second)", n)
	}
}

// Without a capture backend (any OS but Windows) the subcommand says so
// instead of listening on a screen it cannot show.
func TestScreenSubcommandWithoutABackendExplains(t *testing.T) {
	if newScreenBackend != nil {
		t.Skip("this OS has a screen backend")
	}
	if err := RunScreen([]string{"-listen", "127.0.0.1:5900"}); err == nil || !strings.Contains(err.Error(), "-screen-password-file") {
		t.Fatalf("RunScreen without a backend: %v", err)
	}
}

// The options must survive a reboot: Install writes them into the service's
// command line, quoted for the service manager (a path may hold spaces).
func TestServiceOptionsBecomeServiceFlags(t *testing.T) {
	for _, c := range []struct {
		o    ServiceOptions
		want []string
	}{
		{ServiceOptions{}, nil},
		{ServiceOptions{Screen: true}, []string{"-screen"}},
		{ServiceOptions{ScreenPasswordFile: "/etc/cherry/vnc password"}, []string{"-screen-password-file", "/etc/cherry/vnc password"}},
	} {
		if got := c.o.Args(); !slices.Equal(got, c.want) {
			t.Errorf("%+v: Args() = %q, want %q", c.o, got, c.want)
		}
	}
	u := unitFile("/usr/local/bin/cherry-agent", "10.77.2.1", "/home/a", ServiceOptions{ScreenPasswordFile: "/etc/cherry/vnc password"})
	if want := `"-screen-password-file" "/etc/cherry/vnc password"` + "\n"; !strings.Contains(u, want) {
		t.Fatalf("unit lacks %q:\n%s", want, u)
	}
}

// -screen asks for the built-in server, which only Windows has. The Linux
// installer refuses it before it touches the system, saying what to do.
func TestLinuxInstallRefusesTheBuiltInScreenServer(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the Linux installer")
	}
	if err := Install("10.77.2.1", "/home/a", ServiceOptions{Screen: true}); !errors.Is(err, ErrNoBuiltinScreen) {
		t.Fatalf("Install with -screen on Linux: %v", err)
	}
	if !strings.Contains(ErrNoBuiltinScreen.Error(), "-screen-password-file") {
		t.Fatalf("the refusal does not say what to do instead: %v", ErrNoBuiltinScreen)
	}
}

// The firewall rule is the Windows half of "only the host may connect".
func TestScreenFirewallRuleAdmitsOnlyTheHostOnThePort(t *testing.T) {
	want := []string{"advfirewall", "firewall", "add", "rule", "name=CherryScreen", "dir=in", "action=allow",
		"protocol=TCP", "localport=5900", "remoteip=10.77.2.1", "profile=any", "enable=yes"}
	if got := screenFirewallRule("10.77.2.1", config.ScreenPort); !slices.Equal(got, want) {
		t.Fatalf("rule %q, want %q", got, want)
	}
}
