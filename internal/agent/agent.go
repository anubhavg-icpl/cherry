// Package agent is the Cherry guest agent's portable core: the session loop
// and the collectors. It replaces the PowerShell guest script.
//
// WIRE CONTRACT with internal/guestapi (change both together): poll
// GET /currentsession (body = session id or exactly "no"), fetch GET /download
// (sample zip) or, on a URL run, GET /url (openurl.go), POST JSON to
// /api/post/<proctree|proc|reg|net|file|memdump>, POST
// raw dropped-file bytes and process memory dumps to /api/drop (files.go,
// memdump.go), and, when installed with a screen option, POST
// {"password"} to /api/screen (screen.go).
//
// Behaviour kept from the script on purpose: samples are only extracted, never
// executed (the analyst launches them); a failed download or unzip does not
// stop monitoring; any non-200 or error from /currentsession ends the session;
// POST errors are logged, never fatal (the host may be restarting).
//
// OS access goes through Sources (sources.go); the Windows service wrapper and
// installer are in service_windows.go.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ServiceName is the Windows service (SCM) name the installer registers.
const ServiceName = "CherryAgent"

// Config is everything Run needs. Zero intervals take the script's values.
type Config struct {
	BaseURL string // http://<host>:8000
	Dest    string // sample extraction folder (script: %USERPROFILE%\Desktop\temp)
	Sources Sources
	Files   []FileRoot // watched for file activity (files.go); none = not watched
	// OpenURL opens a URL run's URL as the owner of home (openurl.go); nil =
	// this OS's browser launcher. Tests set it so no real browser starts.
	OpenURL func(url, home string) error
	// StartSample starts an autorun sample as the owner of home
	// (autorun.go); nil = the OS's startSample.
	StartSample func(path, home string) error
	// DumpMemory reads a process's memory for the host's YARA (memdump.go);
	// nil = this OS's reader (Windows and Linux; elsewhere no dumps).
	DumpMemory MemDumper
	// DumpDir holds dumps until uploaded; "" = this OS's memdumpDir
	// (beside the binary on Windows, /var/lib/cherry-agent on Linux).
	DumpDir string
	// MemdumpAt are the dump rounds' offsets from the autorun start; nil =
	// defaultMemdumpAt.
	MemdumpAt []time.Duration
	// MemdumpEarly are each target's early dumps' offsets from when it is
	// first seen; nil = defaultMemdumpEarly.
	MemdumpEarly []time.Duration
	// Human starts the simulated-user helper for autorun sessions
	// (human.go); nil = none. cmd/cherry-agent sets StartHuman unless
	// disabled; tests leave it nil so no real cursor moves.
	Human HumanStarter
	// Screen starts the built-in screen server for every session (screen.go;
	// remote guests, #40, #44); nil = none. cmd/cherry-agent sets StartScreen
	// when installed with -screen; tests leave it nil so no port opens.
	Screen ScreenStarter
	// ScreenPasswordFile: the image runs its own VNC server; report the
	// password in this file every session (screen.go). Ignored when Screen is set.
	ScreenPasswordFile string
	Logf               func(string, ...any)

	PollIdle, PollActive, TreeEvery, SniffEvery, FileEvery time.Duration
}

type Agent struct {
	cfg    Config
	hostIP string
	hc     *http.Client
	upc    *http.Client // dropped-file uploads: up to dropMax bytes, so a longer timeout
	hidden pidSet       // the agent's helper processes (human.go, screen.go): never reported as the sample's

	humanMu sync.Mutex
	human   HumanHelper // the session's simulated user, if any: told when the analyst drives (screen.go)
}

func New(cfg Config) (*Agent, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("agent: bad base URL %q", cfg.BaseURL)
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&cfg.PollIdle, 4*time.Second)
	def(&cfg.PollActive, 5*time.Second)
	def(&cfg.TreeEvery, 5*time.Second)
	def(&cfg.SniffEvery, 2*time.Second)
	def(&cfg.FileEvery, 5*time.Second) // a scan walks thousands of entries: slower than the sniffers
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	// 5 s is the script's POST timeout: a hung host must not stall a collector tick.
	return &Agent{cfg: cfg, hostIP: u.Hostname(), hc: &http.Client{Timeout: 5 * time.Second},
		upc: &http.Client{Timeout: 2 * time.Minute}}, nil
}

// Run polls for sessions until ctx ends.
func (a *Agent) Run(ctx context.Context) {
	for ctx.Err() == nil {
		if id := a.currentSession(ctx); id != "" {
			if next := a.runSession(ctx, id); next != "" {
				continue // the host already moved on to the next run
			}
		}
		sleep(ctx, a.cfg.PollIdle)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// currentSession is the host's session id, or "" when none runs (the host
// answers "no") or it cannot be asked.
func (a *Agent) currentSession(ctx context.Context) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.BaseURL+"/currentsession", nil)
	if err != nil {
		return ""
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	id := strings.TrimSpace(string(body))
	if resp.StatusCode != http.StatusOK || id == "no" {
		return ""
	}
	return id
}

// runSession runs session id until the host ends it, and returns the id of
// the session that replaced it, if any. A Stop followed by a Run inside one
// poll interval never shows "no": comparing ids is what makes the agent
// fetch the new run's sample or URL and take fresh baselines.
func (a *Agent) runSession(ctx context.Context, id string) string {
	runURL, isURL := a.fetchRunURL(ctx)
	var auto string
	if !isURL {
		if err := a.fetchSample(ctx); err != nil {
			a.cfg.Logf("sample: %v", err) // keep monitoring: the script did too
		} else {
			auto = a.fetchAutorun(ctx)
		}
	}
	cctx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	var md *memdumper
	var tap memdumpTap
	var human HumanHelper
	primed := a.startCollectors(cctx, &wg, &tap)
	if a.cfg.Screen != nil || a.cfg.ScreenPasswordFile != "" {
		// Any kind of run has a screen to show, so it starts with the
		// session, not with the sample (screen.go).
		wg.Add(1)
		go func() { defer wg.Done(); a.runScreen(cctx) }()
	}
	if isURL {
		// Only once every collector has its baseline: a browser started
		// earlier would be part of the baseline and never reported.
		select {
		case <-primed:
			a.openRunURL(runURL)
		case <-ctx.Done():
		}
	} else if auto != "" {
		// Same rule as the browser: after the baselines, or the sample's
		// own process would be part of them and never reported.
		select {
		case <-primed:
			// The memory-dump baseline is read just before the start, so
			// everything the sample spawns is new to it (memdump.go).
			before, err := a.cfg.Sources.Procs.Processes()
			if err != nil {
				a.cfg.Logf("memdump baseline: %v", err)
			}
			// The simulated user starts just before the sample, so the
			// cursor is already moving when an evasive sample first looks;
			// its PID is hidden before it runs (human.go).
			human = a.startHuman()
			a.setHuman(human)
			started := a.startAutorun(auto)
			if started == "" {
				a.setHuman(nil)
				a.stopHuman(human)
				human = nil
			} else if err == nil {
				md = a.startMemdumps(cctx, &wg, &tap, before, started)
			}
		case <-ctx.Done():
		}
	}
	var next string
	for {
		sleep(ctx, a.cfg.PollActive)
		if ctx.Err() != nil {
			break
		}
		if cur := a.currentSession(ctx); cur != id {
			next = cur
			break
		}
	}
	stop()
	wg.Wait()
	a.setHuman(nil)
	a.stopHuman(human) // collectors are stopped: unhiding its PID now reports nothing
	// "end" round: only when the agent itself is stopping (service stop,
	// guest shutdown) while the host still runs the session. When the HOST
	// ends the session there is nothing to do: it refuses posts and drops
	// once the session is over (guestapi: 409), so a dump then is wasted.
	if md != nil && ctx.Err() != nil {
		ectx, cancel := context.WithTimeout(context.Background(), memdumpEndWait)
		md.round(ectx, reasonEnd, reasonEnd)
		cancel()
	}
	return next
}

// fetchSample downloads /download next to Dest, unzips into Dest and removes the zip.
func (a *Agent) fetchSample(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(a.cfg.Dest), 0o755); err != nil {
		return err
	}
	tmp := a.cfg.Dest + ".zip"
	defer os.Remove(tmp)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.BaseURL+"/download", nil)
	if err != nil {
		return err
	}
	// No overall timeout (samples can be large): the shared client's 5 s would cut it.
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: %s", resp.Status)
	}
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := extractZip(tmp, a.cfg.Dest); err != nil {
		return err
	}
	return handOver(a.cfg.Dest)
}

// handOver gives extracted samples to the analyst. The agent runs as root on
// Linux, so without it the files would be root-owned and not executable from
// the analyst's desktop (sys_linux.go). A no-op on Windows, where the ACL of
// the profile folder already applies.
var handOver = func(dest string) error { return nil }

// === collectors ===

// startCollectors starts one goroutine per collector; the returned channel
// closes when each has finished its first (baseline) tick. Process polls and
// exec events are also handed to tap (memdump.go), which never blocks.
func (a *Agent) startCollectors(ctx context.Context, wg *sync.WaitGroup, tap *memdumpTap) <-chan struct{} {
	s := a.cfg.Sources
	var first sync.WaitGroup
	primed := make(chan struct{})
	var pd procDiff
	var rd regDiff
	tree := newSampleTree(a.cfg.Dest) // lineage.go: whose forks and renames are reported
	nd := netDiff{hostIP: a.hostIP}
	go1 := func(every time.Duration, tick func()) {
		wg.Add(1)
		first.Add(1)
		go func() {
			defer wg.Done()
			tick()
			first.Done()
			for ctx.Err() == nil {
				sleep(ctx, every)
				if ctx.Err() == nil {
					tick()
				}
			}
		}()
	}
	go1(a.cfg.TreeEvery, func() {
		procs, err := s.Procs.Processes()
		if err != nil {
			a.cfg.Logf("proctree: %v", err)
			return
		}
		procs = a.hidden.drop(procs)
		// An empty tree is not posted: the host takes the FIRST proctree as the
		// baseline, so a snapshot taken before explorer starts would blank it.
		if tree := buildTree(procs, s.TreeRoot); len(tree) > 0 {
			a.post(ctx, "proctree", tree)
		}
	})
	go1(a.cfg.SniffEvery, func() {
		procs, err := s.Procs.Processes()
		if err != nil {
			a.cfg.Logf("proc: %v", err)
			return
		}
		procs = a.hidden.drop(procs) // the agent's helper is not the sample's (human.go)
		tap.see(procs...)
		tree.observe(procs...) // a sample whose exec event was lost still gets its tree
		if ev := pd.New(procs); len(ev) > 0 {
			a.post(ctx, "proc", ev)
		}
	})
	go1(a.cfg.SniffEvery, func() {
		vals, err := s.Reg.Values()
		if err != nil {
			a.cfg.Logf("reg: %v", err)
			return
		}
		if ev := rd.New(vals); len(ev) > 0 {
			a.post(ctx, "reg", ev)
		}
	})
	if len(a.cfg.Files) > 0 {
		fsc := newFileScanner(a.cfg.Files) // per session: the baseline is the session's start
		if s.FileWrites != nil {
			a.watchFileWrites(ctx, wg, fsc)
		}
		go1(a.cfg.FileEvery, func() {
			evs := fsc.next()
			if len(evs) == 0 {
				return
			}
			a.post(ctx, "file", evs)
			for _, e := range fsc.toUpload(evs) {
				a.upload(ctx, e.Path)
			}
		})
	}
	go1(a.cfg.SniffEvery, func() {
		conns, err := s.Net.Conns()
		if err != nil {
			a.cfg.Logf("net: %v", err)
			return
		}
		procs, _ := s.Procs.Processes() // names only; unknown owners degrade to "Unknown"
		if ev := nd.New(conns, procs); len(ev) > 0 {
			a.post(ctx, "net", ev)
		}
	})
	if s.Execs != nil {
		// Exec events (#36), batched: a fork loop must not become one POST
		// per process. Full buffer = drop; the poller still sees survivors.
		execs := make(chan ProcEvent, 4096)
		send := func(ev ProcEvent) {
			select {
			case execs <- ev:
			default:
			}
		}
		report := func(p, parent Proc) {
			if a.hidden.has(p.PID) {
				return // the agent's helper (human.go)
			}
			// Synchronously, before the watcher reads its next record: the
			// sample's exec must be in the tree before its forks arrive.
			tree.observe(p)
			if p.kind == kindRenamed {
				// The same process under a new name, not a new one: no Saw
				// (it would take over the PID's identity), no memdumper.
				if pd.ready() {
					send(procEventOf(p, parent))
				}
				return
			}
			// Before Saw's dedupe: the memdumper keeps its own record,
			// and a WerFault seen here is ~1 s ahead of the next poll.
			// It knows processes by the poller's name (pollName).
			mp := p
			mp.Name = pollName(p)
			if parent.PID != 0 {
				tap.see(parent, mp)
			} else {
				tap.see(mp)
			}
			if pd.Saw(p) {
				send(procEventOf(p, parent))
			}
		}
		wg.Add(2)
		go func() {
			defer wg.Done()
			var err error
			if ls, ok := s.Execs.(lineageSource); ok {
				err = ls.watchLineage(ctx, tree, report)
			} else {
				err = s.Execs.Watch(ctx, report)
			}
			if err != nil {
				a.cfg.Logf("exec watch unavailable, polling only: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			t := time.NewTicker(execFlush)
			defer t.Stop()
			var batch []ProcEvent
			for {
				select {
				case <-ctx.Done():
					return
				case e := <-execs:
					batch = append(batch, e)
				case <-t.C:
					if len(batch) > 0 {
						a.post(ctx, "proc", batch)
						batch = nil
					}
				}
			}
		}()
	}
	go func() { first.Wait(); close(primed) }()
	return primed
}

// watchFileWrites runs the kernel's file-write events into fsc (#36):
// paths are queued (a full queue drops: the scanner still sees what
// stays), turned into events while the file exists, and posted in
// batches with their uploads.
func (a *Agent) watchFileWrites(ctx context.Context, wg *sync.WaitGroup, fsc *fileScanner) {
	paths := make(chan string, 4096)
	wg.Add(2)
	go func() {
		defer wg.Done()
		err := a.cfg.Sources.FileWrites.Watch(ctx, a.cfg.Files, func(p string) {
			if underRoots(p, a.cfg.Files) { // cheap filter before queueing: the mark is filesystem-wide
				select {
				case paths <- p:
				default:
				}
			}
		})
		if err != nil {
			a.cfg.Logf("file write events unavailable, scanning only: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		t := time.NewTicker(execFlush)
		defer t.Stop()
		var batch []FileEvent
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-paths:
				if ev, ok := fsc.pushed(p); ok {
					batch = append(batch, ev)
					for _, e := range fsc.toUpload([]FileEvent{ev}) {
						a.upload(ctx, e.Path) // now, before the sample can delete it
					}
				}
			case <-t.C:
				if len(batch) > 0 {
					a.post(ctx, "file", batch)
					batch = nil
				}
			}
		}
	}()
}

// execFlush is how often exec events are posted, batched.
const execFlush = 250 * time.Millisecond

// upload sends one dropped file's bytes; the host hashes them itself.
func (a *Agent) upload(ctx context.Context, path string) { a.uploadAs(ctx, path, path) }

// uploadAs sends the bytes of the file at path as a drop named guestPath:
// memory dumps are temp files reported as "memory:<pid>:<image>"
// (memdump.go). guestPath is data to the host, never checked here.
func (a *Agent) uploadAs(ctx context.Context, path, guestPath string) {
	f, err := os.Open(path)
	if err != nil {
		a.cfg.Logf("drop %s: %v", guestPath, err)
		return
	}
	defer f.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.BaseURL+"/api/drop", io.LimitReader(f, dropMax))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Cherry-Path", url.PathEscape(guestPath)) // header-safe whatever the name
	resp, err := a.upc.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			a.cfg.Logf("drop %s: %v", guestPath, err)
		}
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func (a *Agent) post(ctx context.Context, typ string, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		a.cfg.Logf("post %s: %v", typ, err)
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.BaseURL+"/api/post/"+typ, bytes.NewReader(body))
	if err != nil {
		a.cfg.Logf("post %s: %v", typ, err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.hc.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			a.cfg.Logf("post %s: %v", typ, err)
		}
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}
