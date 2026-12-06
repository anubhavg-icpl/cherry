package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// === fakes ===

type fakeSrc struct {
	mu    sync.Mutex
	procs []Proc
	conns []Conn
	regs  []RegValue
}

func (f *fakeSrc) set(fn func(*fakeSrc)) { f.mu.Lock(); fn(f); f.mu.Unlock() }
func (f *fakeSrc) Processes() ([]Proc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Proc(nil), f.procs...), nil
}
func (f *fakeSrc) Conns() ([]Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Conn(nil), f.conns...), nil
}
func (f *fakeSrc) Values() ([]RegValue, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]RegValue(nil), f.regs...), nil
}

// fakeHost is the guestapi side: a switchable /currentsession plus recorders.
type fakeHost struct {
	srv       *httptest.Server
	session   atomic.Value // string
	downloads atomic.Int32
	mu        sync.Mutex
	posts     map[string][][]byte
	drops     map[string][]byte // X-Cherry-Path (unescaped) -> body
	url       string            // non-empty: a URL run (#19)
	zip       []byte
	screens   [][]byte     // POST /api/screen bodies (screen.go), in order
	screenSt  atomic.Int32 // the status /api/screen answers with; 0 = 200
	autorun   string       // non-empty: GET /autorun names this zip entry
}

func newHost(t *testing.T, zipBytes []byte) *fakeHost {
	h := &fakeHost{posts: map[string][][]byte{}, drops: map[string][]byte{}, zip: zipBytes}
	h.session.Store("no")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /currentsession", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(h.session.Load().(string))) })
	mux.HandleFunc("GET /download", func(w http.ResponseWriter, _ *http.Request) { h.downloads.Add(1); w.Write(h.zip) })
	mux.HandleFunc("POST /api/post/{typ}", func(w http.ResponseWriter, r *http.Request) {
		var b bytes.Buffer
		b.ReadFrom(r.Body)
		h.mu.Lock()
		h.posts[r.PathValue("typ")] = append(h.posts[r.PathValue("typ")], b.Bytes())
		h.mu.Unlock()
		w.Write([]byte("Data received"))
	})
	mux.HandleFunc("GET /url", func(w http.ResponseWriter, _ *http.Request) {
		h.mu.Lock()
		u := h.url
		h.mu.Unlock()
		if u == "" {
			http.NotFound(w, nil)
			return
		}
		w.Write([]byte(u))
	})
	mux.HandleFunc("GET /autorun", func(w http.ResponseWriter, _ *http.Request) {
		h.mu.Lock()
		a := h.autorun
		h.mu.Unlock()
		if a == "" {
			http.NotFound(w, nil)
			return
		}
		w.Write([]byte(a))
	})
	mux.HandleFunc("POST /api/screen", func(w http.ResponseWriter, r *http.Request) {
		var b bytes.Buffer
		b.ReadFrom(r.Body)
		h.mu.Lock()
		h.screens = append(h.screens, b.Bytes())
		h.mu.Unlock()
		if st := int(h.screenSt.Load()); st != 0 {
			http.Error(w, "no", st)
			return
		}
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("POST /api/drop", func(w http.ResponseWriter, r *http.Request) {
		var b bytes.Buffer
		b.ReadFrom(r.Body)
		p, _ := url.PathUnescape(r.Header.Get("X-Cherry-Path"))
		h.mu.Lock()
		h.drops[p] = b.Bytes()
		h.mu.Unlock()
	})
	h.srv = httptest.NewServer(mux)
	t.Cleanup(h.srv.Close)
	return h
}

func (h *fakeHost) count(typ string) int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.posts[typ]) }
func (h *fakeHost) total() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, p := range h.posts {
		n += len(p)
	}
	return n
}
func (h *fakeHost) first(typ string) []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.posts[typ][0]
}

func makeZip(t *testing.T, files map[string]string) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	zw.Close()
	return b.Bytes()
}

func startAgent(t *testing.T, h *fakeHost, src *fakeSrc, dest string) (stop func()) {
	a, err := New(Config{
		BaseURL: h.srv.URL, Dest: dest, Sources: Sources{Procs: src, Net: src, Reg: src},
		PollIdle: 5 * time.Millisecond, PollActive: 5 * time.Millisecond,
		TreeEvery: 5 * time.Millisecond, SniffEvery: 5 * time.Millisecond, Logf: t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	return func() { cancel(); <-done }
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// === session loop ===

func TestSessionLoopStartsCollectorsOnlyWhenNotNo(t *testing.T) {
	h := newHost(t, makeZip(t, map[string]string{"sample.txt": "x"}))
	src := &fakeSrc{procs: []Proc{{PID: 10, PPID: 1, Name: "explorer.exe"}}}
	dest := filepath.Join(t.TempDir(), "Desktop", "temp")
	stop := startAgent(t, h, src, dest)
	defer stop()

	time.Sleep(100 * time.Millisecond) // many idle polls
	if h.downloads.Load() != 0 || h.total() != 0 {
		t.Fatalf("session is \"no\": downloaded=%d posts=%d", h.downloads.Load(), h.total())
	}
	h.session.Store("3f2c0c3e-aaaa")
	waitFor(t, "proctree post", func() bool { return h.count("proctree") > 0 })
	if h.downloads.Load() != 1 {
		t.Fatalf("sample downloaded %d times, want 1", h.downloads.Load())
	}
	if _, err := os.Stat(filepath.Join(dest, "sample.txt")); err != nil {
		t.Fatalf("sample not extracted to the Desktop\\temp folder: %v", err)
	}
	if _, err := os.Stat(dest + ".zip"); err == nil {
		t.Fatal("temp zip left behind")
	}
}

func TestSessionEndStopsCollectors(t *testing.T) {
	h := newHost(t, makeZip(t, map[string]string{"a": "b"}))
	src := &fakeSrc{procs: []Proc{{PID: 10, PPID: 1, Name: "explorer.exe"}}}
	stop := startAgent(t, h, src, filepath.Join(t.TempDir(), "temp"))
	defer stop()

	h.session.Store("id1")
	waitFor(t, "posts while active", func() bool { return h.count("proctree") >= 2 })
	h.session.Store("no")
	time.Sleep(100 * time.Millisecond) // let in-flight ticks drain
	before := h.total()
	time.Sleep(150 * time.Millisecond)
	if after := h.total(); after != before {
		t.Fatalf("collectors kept posting after session end: %d -> %d", before, after)
	}
}

func TestFailedDownloadStillStartsCollectors(t *testing.T) {
	h := newHost(t, []byte("not a zip"))
	src := &fakeSrc{procs: []Proc{{PID: 10, PPID: 1, Name: "explorer.exe"}}}
	stop := startAgent(t, h, src, filepath.Join(t.TempDir(), "temp"))
	defer stop()
	h.session.Store("id1")
	waitFor(t, "proctree despite bad zip", func() bool { return h.count("proctree") > 0 })
}

// === zip ===

func TestZipSlipEntryRejected(t *testing.T) {
	for _, name := range []string{"../evil.txt", `..\evil.txt`, "a/../../evil.txt", "/abs/evil.txt"} {
		root := t.TempDir()
		dest := filepath.Join(root, "dest")
		zp := filepath.Join(root, "s.zip")
		os.WriteFile(zp, makeZip(t, map[string]string{name: "pwn"}), 0o644)
		if err := extractZip(zp, dest); err == nil {
			t.Errorf("entry %q was accepted", name)
		}
		if _, err := os.Stat(filepath.Join(root, "evil.txt")); err == nil {
			t.Errorf("entry %q escaped dest", name)
		}
	}
}

func TestZipNestedEntriesExtractAndOverwrite(t *testing.T) {
	root := t.TempDir()
	zp := filepath.Join(root, "s.zip")
	os.WriteFile(zp, makeZip(t, map[string]string{"dir/inner.exe": "new"}), 0o644)
	dest := filepath.Join(root, "temp")
	os.MkdirAll(filepath.Join(dest, "dir"), 0o755)
	os.WriteFile(filepath.Join(dest, "dir", "inner.exe"), []byte("old-longer-content"), 0o644)
	if err := extractZip(zp, dest); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "dir", "inner.exe")); string(b) != "new" {
		t.Fatalf("got %q, want overwrite with truncation", b)
	}
}

// === wire contract ===

func TestPostedPayloadFieldNamesMatchHostAnalysis(t *testing.T) {
	h := newHost(t, makeZip(t, map[string]string{"a": "b"}))
	a := netip.MustParseAddr
	src := &fakeSrc{
		procs: []Proc{{PID: 10, PPID: 1, Name: "explorer.exe", Cmdline: "explorer"}, {PID: 11, PPID: 10, Name: "cmd.exe"}},
		regs:  []RegValue{{`HKEY_LOCAL_MACHINE\x`, "Old", "o"}},
		conns: []Conn{{a("10.0.0.2"), a("1.1.1.1"), 1, 443, "Established", 11}},
	}
	stop := startAgent(t, h, src, filepath.Join(t.TempDir(), "temp"))
	defer stop()
	h.session.Store("id1")
	waitFor(t, "baseline ticks", func() bool { return h.count("proctree") >= 2 })
	time.Sleep(30 * time.Millisecond) // baselines for proc/reg/net are primed now
	src.set(func(f *fakeSrc) {
		f.procs = append(f.procs, Proc{PID: 12, PPID: 11, Name: "evil.exe", Path: `C:\evil.exe`, Cmdline: "evil"})
		f.regs = append(f.regs, RegValue{`HKEY_LOCAL_MACHINE\x`, "New", "n"})
		f.conns = append(f.conns, Conn{a("10.0.0.2"), a("2.2.2.2"), 2, 80, "Established", 12})
	})
	waitFor(t, "proc+reg+net posts", func() bool { return h.count("proc") > 0 && h.count("reg") > 0 && h.count("net") > 0 })

	// Field names are exactly the ones internal/analysis/enrich.go reads
	// (flatten, procCard, regCard, netCard).
	want := map[string][]string{
		"proc":     {"ProcessName", "Id", "Path", "ParentProcessName", "ParentProcessId", "CommandLine"},
		"reg":      {"PSPath", "Name", "Value"},
		"net":      {"LocalAddress", "LocalPort", "RemoteAddress", "RemotePort", "State", "Protocol", "OwningProcess", "OwningProcessName"},
		"proctree": {"name", "pid", "cmdline", "childs"},
	}
	for typ, keys := range want {
		var arr []map[string]any // the host accepts one object or an array; we always send an array
		if err := json.Unmarshal(h.first(typ), &arr); err != nil || len(arr) == 0 {
			t.Fatalf("%s: payload not a JSON array of objects: %v %s", typ, err, h.first(typ))
		}
		for _, k := range keys {
			if _, ok := arr[0][k]; !ok {
				t.Errorf("%s payload lacks field %q: %s", typ, k, h.first(typ))
			}
		}
	}
	if !strings.Contains(string(h.first("proc")), `"ProcessName":"evil"`) {
		t.Errorf("ProcessName must be the Get-Process style name without .exe: %s", h.first("proc"))
	}
}

// #18 end to end in the agent: a file the sample drops during the session is
// reported over /api/post/file and its bytes arrive at /api/drop; files
// present before the session (the extracted sample) are not.
func TestDroppedFileIsReportedAndUploaded(t *testing.T) {
	h := newHost(t, makeZip(t, map[string]string{"sample.exe": "MZ sample"}))
	watch := t.TempDir()
	dest := filepath.Join(watch, "Desktop", "temp")
	a, err := New(Config{
		BaseURL: h.srv.URL, Dest: dest, Sources: Sources{Procs: &fakeSrc{}, Net: &fakeSrc{}, Reg: &fakeSrc{}},
		Files:    []FileRoot{{Dir: watch, Depth: 4}},
		PollIdle: 5 * time.Millisecond, PollActive: 5 * time.Millisecond, TreeEvery: time.Hour,
		SniffEvery: time.Hour, FileEvery: 10 * time.Millisecond, Logf: t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	h.session.Store("s1")
	waitFor(t, "the sample to be extracted", func() bool { _, err := os.Stat(filepath.Join(dest, "sample.exe")); return err == nil })
	time.Sleep(50 * time.Millisecond) // let the baseline scan run
	payload := filepath.Join(watch, "AppData", "evil.dll")
	os.MkdirAll(filepath.Dir(payload), 0o755)
	os.WriteFile(payload, []byte("MZ dropped"), 0o644)
	waitFor(t, "the drop upload", func() bool { h.mu.Lock(); defer h.mu.Unlock(); return string(h.drops[payload]) == "MZ dropped" })
	var evs []FileEvent
	json.Unmarshal(h.first("file"), &evs)
	if len(evs) != 1 || evs[0].Action != "created" || evs[0].Path != payload || evs[0].SHA256 != hexsum("MZ dropped") {
		t.Fatalf("file events: %+v", evs)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.drops) != 1 {
		t.Fatalf("uploaded more than the dropped file: %d", len(h.drops))
	}
}

// #19: on a URL run the agent downloads no zip, leaves a shortcut in Dest
// and opens the URL as the analyst's user, but only after the process
// baseline, so the browser shows up as a new process. A URL that fails the
// agent's own check (it becomes a command-line argument) is never opened.
func TestURLRunOpensTheBrowserAfterTheBaseline(t *testing.T) {
	for _, tc := range []struct{ url, opened string }{
		{"https://phish.example/login?a=1", "https://phish.example/login?a=1"},
		{`https://x/" & calc & "`, ""},
	} {
		h := newHost(t, makeZip(t, map[string]string{"stale.exe": "x"}))
		h.url = tc.url
		src := &fakeSrc{}
		var mu sync.Mutex
		var order []string
		openURL := func(u, home string) error {
			mu.Lock()
			order = append(order, "open "+u+" "+filepath.Base(home))
			mu.Unlock()
			return nil
		}
		home := filepath.Join(t.TempDir(), "analyst")
		dest := filepath.Join(home, "Desktop", "temp")
		probe := &probeSrc{fakeSrc: src, onCall: func() { mu.Lock(); order = append(order, "procs"); mu.Unlock() }}
		a, _ := New(Config{BaseURL: h.srv.URL, Dest: dest, Sources: Sources{Procs: probe, Net: src, Reg: src}, OpenURL: openURL,
			PollIdle: 5 * time.Millisecond, PollActive: 5 * time.Millisecond, TreeEvery: time.Hour, SniffEvery: time.Hour, Logf: t.Logf})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { a.Run(ctx); close(done) }()
		h.session.Store("s1")
		waitFor(t, "the run to start", func() bool { mu.Lock(); defer mu.Unlock(); return len(order) >= 2 })
		time.Sleep(30 * time.Millisecond)
		cancel()
		<-done
		var opened []string
		for i, o := range order {
			if strings.HasPrefix(o, "open ") {
				opened = append(opened, o)
				if !slices.Contains(order[:i], "procs") {
					t.Errorf("%s: browser opened before the process baseline: %v", tc.url, order)
				}
			}
		}
		if tc.opened == "" {
			if len(opened) != 0 {
				t.Errorf("hostile URL opened: %v", opened)
			}
			continue
		}
		if len(opened) != 1 || opened[0] != "open "+tc.opened+" analyst" {
			t.Errorf("opened %v", opened)
		}
		if h.downloads.Load() != 0 {
			t.Errorf("a URL run downloaded the stale zip")
		}
		name, want := shortcut(runtime.GOOS, tc.opened)
		if b, err := os.ReadFile(filepath.Join(dest, name)); err != nil || string(b) != want {
			t.Errorf("shortcut: %q %v", b, err)
		}
	}
}

// probeSrc reports every process-table read (the baseline is the first).
type probeSrc struct {
	*fakeSrc
	onCall func()
}

// Processes takes a while, like a real table walk, and reports when it is
// done: the baseline exists only then.
func (p *probeSrc) Processes() ([]Proc, error) {
	time.Sleep(40 * time.Millisecond)
	defer p.onCall()
	return p.fakeSrc.Processes()
}

func TestShortcutsReopenTheURL(t *testing.T) {
	if n, c := shortcut("windows", "https://x/a?b=1"); n != "Submitted URL.url" || c != "[InternetShortcut]\r\nURL=https://x/a?b=1\r\n" {
		t.Fatalf("windows: %q %q", n, c)
	}
	if n, c := shortcut("linux", "https://x/"); n != "submitted-url.desktop" || !strings.Contains(c, "Type=Link\n") || !strings.Contains(c, "URL=https://x/\n") {
		t.Fatalf("linux: %q %q", n, c)
	}
}

// Stop then Run inside one poll interval: the host never answers "no", only
// a new id. The agent must start the new run (fetch its sample), not keep
// the old one going. Found by the real-VM e2e (internal/e2e/vm_test.go).
func TestBackToBackRunsStartANewSession(t *testing.T) {
	h := newHost(t, makeZip(t, map[string]string{"a.exe": "x"}))
	src := &fakeSrc{}
	a, _ := New(Config{BaseURL: h.srv.URL, Dest: t.TempDir(), Sources: Sources{Procs: src, Net: src, Reg: src},
		PollIdle: 5 * time.Millisecond, PollActive: 5 * time.Millisecond, TreeEvery: time.Hour, SniffEvery: time.Hour, Logf: t.Logf})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	h.session.Store("s1")
	waitFor(t, "the first run's sample", func() bool { return h.downloads.Load() == 1 })
	h.session.Store("s2")
	waitFor(t, "the second run's sample", func() bool { return h.downloads.Load() == 2 })
	cancel()
	<-done
}

// The agent starts the host's autorun entry once, after the
// baselines, from Dest; a name escaping Dest is never started.
func TestAutorunStartsTheSampleAfterTheBaseline(t *testing.T) {
	for _, c := range []struct{ entry, want string }{{"dir/payload.exe", "dir/payload.exe"}, {"../escape.exe", ""}} {
		h := newHost(t, makeZip(t, map[string]string{"dir/payload.exe": "MZ"}))
		mux := http.NewServeMux()
		mux.HandleFunc("GET /autorun", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(c.entry)) })
		mux.Handle("/", h.srv.Config.Handler)
		srv := httptest.NewServer(mux)
		defer srv.Close()
		dest := filepath.Join(t.TempDir(), "home", "Desktop", "temp")
		// A real file where "../escape.exe" points: only the name check
		// keeps the agent from starting it.
		os.MkdirAll(filepath.Dir(dest), 0o755)
		os.WriteFile(filepath.Join(filepath.Dir(dest), "escape.exe"), []byte("MZ"), 0o755)
		src := &fakeSrc{procs: []Proc{{PID: 1, Name: "init"}}}
		started := make(chan string, 4)
		primedAt := make(chan struct{})
		var once sync.Once
		probe := &probeSrc{src, func() { once.Do(func() { close(primedAt) }) }}
		a, _ := New(Config{BaseURL: srv.URL, Dest: dest, Sources: Sources{Procs: probe, Net: src, Reg: src},
			PollIdle: 5 * time.Millisecond, PollActive: 5 * time.Millisecond, TreeEvery: time.Hour, SniffEvery: 5 * time.Millisecond, Logf: t.Logf,
			StartSample: func(p, home string) error {
				select {
				case <-primedAt:
				default:
					t.Error("started before the process baseline")
				}
				if home != filepath.Dir(filepath.Dir(dest)) {
					t.Errorf("home %s", home)
				}
				started <- p
				return nil
			}})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { a.Run(ctx); close(done) }()
		h.session.Store("s1")
		time.Sleep(200 * time.Millisecond)
		cancel()
		<-done
		close(started)
		var got []string
		for p := range started {
			got = append(got, p)
		}
		want := []string{}
		if c.want != "" {
			want = []string{filepath.Join(dest, filepath.FromSlash(c.want))}
		}
		if len(got) != len(want) || (len(want) == 1 && got[0] != want[0]) {
			t.Fatalf("%q: started %v, want %v", c.entry, got, want)
		}
	}
}
