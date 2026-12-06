// screen.go: the guest's screen for the Cherry host (#40, #44). A remote
// ("cloud") guest has no hypervisor console to put in the Screen tab, so the
// guest serves its own display over RFB (VNC) and the HOST connects to it
// (internal/guestscreen). Two ways to have one; the wire contract is the same:
//
//		POST /api/screen {"password": "<1-64 printable ASCII>"}   guest -> host
//		host dials THIS guest on config.ScreenPort, VNC Authentication
//
//	  - Built-in (`run -screen`, Windows): the agent starts `cherry-agent screen`
//	    in the console user's session (screen_windows.go; a SYSTEM service in
//	    session 0 cannot see or drive the user's desktop), gives it a fresh random
//	    password on its stdin and, once it is listening, reports that password.
//	  - The image's own VNC server (`run -screen-password-file`, any OS): the
//	    agent only reports the password found in that file. Cherry never starts,
//	    configures or trusts the server beyond that; any RFB 3.7+ server using
//	    VNC Authentication works (x11vnc: docs/REMOTE-GUESTS.md).
//
// Invariants:
//   - The password travels only on the helper's stdin pipe, the guest API
//     (private guest subnet) and RFB's challenge/response. Never a command
//     line, an environment variable, the agent log or a file the agent writes.
//   - The helper binds ONE address, the guest's own on the network that routes
//     to the host (screenListen), never 0.0.0.0: a second NIC or loopback never
//     serves the desktop.
//   - The helper dies with its stdin pipe (the agent ended the session or
//     died) and its PID is hidden from every report before it runs, like the
//     simulated user's (human.go): the analyst's screen is not sample activity.
//   - A screen server restart gets a NEW password and a new report: the host
//     keeps only the newest (session.Store.SetScreenFrom).
//
// Helper protocol, `cherry-agent screen -listen <ip:port>` over its stdio:
//
//	stdin   one line, the password; then nothing. EOF = exit.
//	stdout  "ready" once listening; "input" (at most 4 a second) when an
//	        authenticated client injected input; any other line is log text.
//
// "input" is how the simulated user learns the analyst is driving (Yielder).
//
// Sections: TYPES / AGENT SIDE / PASSWORD FILE / HELPER.
package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/rfb"
)

// === TYPES ===

// ScreenSpec is what the screen server is started with.
type ScreenSpec struct {
	Listen   string // ip:port: the guest's own address and config.ScreenPort
	Password string // fresh per launch; the helper reads it from stdin, never argv
}

// ScreenHelper is a running `cherry-agent screen` process.
type ScreenHelper interface {
	PID() uint32
	// Events carries the helper's stdout lines ("ready", "input", log text)
	// and is closed when the helper has exited. A reader that falls behind
	// loses "input" lines, never "ready".
	Events() <-chan string
	Stop() // ends it and waits for it (bounded); safe to call twice
}

// ScreenStarter starts the helper. It MUST call hide(pid) before the helper's
// first instruction runs (Windows: created suspended, hidden, resumed).
type ScreenStarter func(spec ScreenSpec, hide func(pid uint32)) (ScreenHelper, error)

// StartScreen is this OS's ScreenStarter (screen_windows.go); nil where the
// agent has no built-in screen server (Linux: the image runs a VNC server).
var StartScreen ScreenStarter

// newScreenBackend is this OS's screen capture and input injection
// (screen_windows.go); nil = the helper cannot run here.
var newScreenBackend func() (rfb.FrameSource, rfb.InputSink, error)

// Timing of the agent side. Variables so tests need not wait seconds.
var (
	screenReadyWithin = 20 * time.Second // a helper that has not said "ready" by then is killed and restarted
	screenRetryMin    = time.Second      // reporting the password: first retry...
	screenRetryMax    = 10 * time.Second // ...doubling up to this
	screenRestartMin  = 2 * time.Second  // restarting a helper that exited: first wait...
	screenRestartMax  = 30 * time.Second // ...doubling up to this
	screenStable      = time.Minute      // a helper that ran this long resets the restart wait
)

// ServiceOptions are the installed service's optional features. Install
// writes them into the service's command line (Args), so they survive a
// reboot; `run` takes the same flags.
type ServiceOptions struct {
	// Screen serves this guest's screen with the built-in server (Windows).
	Screen bool
	// ScreenPasswordFile: the image's own VNC server's password file; the
	// agent reports its first line each session (any OS).
	ScreenPasswordFile string
}

// Args are the `run` flags for o.
func (o ServiceOptions) Args() []string {
	var a []string
	if o.Screen {
		a = append(a, "-screen")
	}
	if o.ScreenPasswordFile != "" {
		a = append(a, "-screen-password-file", o.ScreenPasswordFile)
	}
	return a
}

// ErrNoBuiltinScreen is what -screen says where the agent has no built-in
// screen server.
var ErrNoBuiltinScreen = errors.New("-screen: the built-in screen server is Windows-only; on Linux run a VNC server and pass -screen-password-file <path> (docs/REMOTE-GUESTS.md)")

// === AGENT SIDE ===

// runScreen makes the session's screen available to the host until ctx ends.
// Nothing happens unless the agent was installed with a screen option: a
// libvirt guest has its hypervisor's console and must not open a port.
func (a *Agent) runScreen(ctx context.Context) {
	switch {
	case a.cfg.Screen != nil:
		a.serveScreen(ctx)
	case a.cfg.ScreenPasswordFile != "":
		a.reportScreenFile(ctx)
	}
}

// serveScreen keeps one helper running for the session, restarting it (with
// a new password) when it exits.
func (a *Agent) serveScreen(ctx context.Context) {
	wait := screenRestartMin
	for ctx.Err() == nil {
		began := time.Now()
		a.screenOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(began) >= screenStable {
			wait = screenRestartMin
		}
		sleep(ctx, wait)
		wait = min(wait*2, screenRestartMax)
	}
}

// screenOnce runs one helper from launch to exit (or until ctx ends).
func (a *Agent) screenOnce(ctx context.Context) {
	listen, err := a.screenListen()
	if err != nil {
		a.cfg.Logf("screen: no address to serve on: %v", err)
		return
	}
	pw, err := newScreenPassword()
	if err != nil {
		a.cfg.Logf("screen: %v", err)
		return
	}
	var pid uint32
	h, err := a.cfg.Screen(ScreenSpec{Listen: listen, Password: pw}, func(p uint32) { pid = p; a.hidden.add(p) })
	if err != nil {
		if pid != 0 {
			a.hidden.remove(pid) // never leave a stale PID hidden: a sample may reuse it
		}
		a.cfg.Logf("screen: not started: %v", err)
		return
	}
	a.cfg.Logf("screen: server started (pid %d) on %s", h.PID(), listen)
	rctx, cancel := context.WithCancel(ctx)
	var reporters sync.WaitGroup
	defer func() {
		cancel()
		reporters.Wait()
		h.Stop()
		a.hidden.remove(h.PID()) // only after Stop: its PID cannot be reused while the handle is open
	}()
	ready := time.NewTimer(screenReadyWithin)
	defer ready.Stop()
	isReady := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ready.C:
			if !isReady {
				a.cfg.Logf("screen: server did not become ready in %v; restarting it", screenReadyWithin)
				return
			}
		case ev, ok := <-h.Events():
			if !ok {
				a.cfg.Logf("screen: server exited")
				return
			}
			switch ev {
			case "ready":
				if !isReady {
					isReady = true
					reporters.Add(1)
					go func() { defer reporters.Done(); a.reportScreen(rctx, pw) }()
				}
			case "input":
				a.analystActive()
			default:
				a.cfg.Logf("%s", ev)
			}
		}
	}
}

// analystActive tells the simulated user, if one runs, that the analyst is
// using the desktop.
func (a *Agent) analystActive() {
	a.humanMu.Lock()
	h := a.human
	a.humanMu.Unlock()
	if y, ok := h.(Yielder); ok {
		y.Yield()
	}
}

func (a *Agent) setHuman(h HumanHelper) {
	a.humanMu.Lock()
	a.human = h
	a.humanMu.Unlock()
}

// screenListen is the address the helper binds: this guest's own address on
// the route to the host, on config.ScreenPort. A UDP "connect" asks the
// kernel for the route without sending a packet.
func (a *Agent) screenListen() (string, error) {
	c, err := net.Dial("udp", net.JoinHostPort(a.hostIP, "9"))
	if err != nil {
		return "", err
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || ua.IP == nil || ua.IP.IsUnspecified() {
		return "", fmt.Errorf("no local address towards %s", a.hostIP)
	}
	return net.JoinHostPort(ua.IP.String(), strconv.Itoa(config.ScreenPort)), nil
}

// reportScreen tells the host the screen password until it takes: the host
// may be restarting, or not have bound this guest yet (409). 400 is final
// (the host refused the password itself). The password is never logged.
func (a *Agent) reportScreen(ctx context.Context, password string) {
	body, err := json.Marshal(struct {
		Password string `json:"password"`
	}{password})
	if err != nil {
		return
	}
	delay := screenRetryMin
	logged := false
	for ctx.Err() == nil {
		status, err := a.postScreen(ctx, body)
		switch {
		case err == nil && status == http.StatusOK:
			return
		case err == nil && status == http.StatusBadRequest:
			a.cfg.Logf("screen: the host refused the screen password")
			return
		case !logged && ctx.Err() == nil:
			logged = true
			if err != nil {
				a.cfg.Logf("screen: reporting to the host: %v (retrying)", err)
			} else {
				a.cfg.Logf("screen: reporting to the host: status %d (retrying)", status)
			}
		}
		sleep(ctx, delay)
		delay = min(delay*2, screenRetryMax)
	}
}

func (a *Agent) postScreen(ctx context.Context, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.BaseURL+"/api/screen", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.hc.Do(req)
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
	resp.Body.Close()
	return resp.StatusCode, nil
}

// passwordAlphabet is every printable ASCII character but space: the set the
// host accepts (session.validScreenPassword). Only the low 7 bits of each of
// 8 bytes key VNC Authentication's DES, so this is as much entropy as the
// scheme can hold: log2(94^8) = ~52 bits.
const passwordAlphabet = "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"

// screenPasswordLen is VNC Authentication's key length: bytes beyond the
// eighth are ignored, so a longer password would only look stronger.
const screenPasswordLen = 8

// newScreenPassword returns 8 uniformly random printable characters.
func newScreenPassword() (string, error) {
	out := make([]byte, 0, screenPasswordLen)
	// Rejection sampling: 256 is not a multiple of 94, and a modulo would
	// favour the first 68 characters.
	limit := byte(256 - 256%len(passwordAlphabet))
	buf := make([]byte, 32)
	for len(out) < screenPasswordLen {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("random password: %w", err)
		}
		for _, b := range buf {
			if b < limit && len(out) < screenPasswordLen {
				out = append(out, passwordAlphabet[int(b)%len(passwordAlphabet)])
			}
		}
	}
	return string(out), nil
}

// screenRuleName names the Windows Firewall rule below; the installer deletes
// it by this name at uninstall and before re-adding it.
const screenRuleName = "CherryScreen"

// screenFirewallRule is the `netsh` argument list that admits the Cherry host
// to the screen port and nobody else: inbound TCP, that one port, that one
// remote address, on every network profile. The agent installer adds it; the
// cloud security group is the second lock.
func screenFirewallRule(hostIP string, port int) []string {
	return []string{"advfirewall", "firewall", "add", "rule",
		"name=" + screenRuleName, "dir=in", "action=allow", "protocol=TCP",
		"localport=" + strconv.Itoa(port), "remoteip=" + hostIP, "profile=any", "enable=yes"}
}

// === PASSWORD FILE ===

// reportScreenFile reports the password of the image's own VNC server, read
// fresh at every session start (the file may be rewritten between runs).
func (a *Agent) reportScreenFile(ctx context.Context) {
	delay := screenRetryMin
	var lastErr string
	for ctx.Err() == nil {
		pw, err := readScreenPasswordFile(a.cfg.ScreenPasswordFile)
		if err == nil {
			a.reportScreen(ctx, pw)
			return
		}
		if msg := err.Error(); msg != lastErr {
			lastErr = msg
			a.cfg.Logf("screen: %v", err)
		}
		sleep(ctx, delay)
		delay = min(delay*2, screenRetryMax)
	}
}

// readScreenPasswordFile is the first line of path. Errors never include the
// file's contents: they reach the log.
func readScreenPasswordFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("password file: %w", err)
	}
	defer f.Close()
	line, err := bufio.NewReader(io.LimitReader(f, 1<<10)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("password file %s: %w", path, err)
	}
	pw := strings.TrimRight(line, "\r\n")
	if !printablePassword(pw) {
		return "", fmt.Errorf("password file %s: the first line must be 1-64 printable ASCII characters without spaces", path)
	}
	return pw, nil
}

// printablePassword is session.validScreenPassword: the host refuses
// anything else, so the agent says why in its own log instead.
func printablePassword(p string) bool {
	if p == "" || len(p) > 64 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x21 || p[i] > 0x7e {
			return false
		}
	}
	return true
}

// === HELPER ===

// RunScreen is `cherry-agent screen -listen <ip:port>`: the screen server the
// agent starts in the console user's session. It exits when its stdin
// reaches EOF (the agent ended the session, or died).
func RunScreen(args []string) error {
	fs := flag.NewFlagSet("screen", flag.ContinueOnError)
	listen := fs.String("listen", "", "ip:port: the guest's own address and the screen port")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if newScreenBackend == nil {
		return errors.New("screen: no screen capture on this OS (Windows guests only; on Linux run a VNC server and use -screen-password-file)")
	}
	return serveScreenHelper(context.Background(), os.Stdin, os.Stdout, *listen, newScreenBackend)
}

// serveScreenHelper is RunScreen with its I/O injected, for tests.
func serveScreenHelper(ctx context.Context, stdin io.Reader, stdout io.Writer, listen string,
	backend func() (rfb.FrameSource, rfb.InputSink, error)) error {
	ap, err := netip.ParseAddrPort(listen)
	if err != nil || ap.Addr().IsUnspecified() || ap.Port() == 0 {
		// Never 0.0.0.0, :port or a name: see the file comment.
		return fmt.Errorf("screen: -listen needs the guest's own ip:port, got %q", listen)
	}
	in := bufio.NewReaderSize(stdin, 256)
	pw, err := readPasswordLine(in)
	if err != nil {
		return err
	}
	src, sink, err := backend()
	if err != nil {
		return fmt.Errorf("screen: %w", err)
	}
	ln, err := net.Listen("tcp", ap.String())
	if err != nil {
		return fmt.Errorf("screen: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { io.Copy(io.Discard, in); cancel() }() // EOF: the agent is gone

	out := &lineWriter{w: stdout}
	ann := newAnnouncer(out)
	defer ann.stop()
	name, _ := os.Hostname()
	srv := &rfb.Server{
		Password:   pw,
		Name:       cleanName(name),
		Source:     src,
		Input:      announcing{sink, ann},
		MaxClients: 4, // the Screen tab, a screenshot grab, and a reload overlapping
		Logf:       func(f string, a ...any) { out.line("screen: " + fmt.Sprintf(f, a...)) },
	}
	out.line("ready")
	return srv.Serve(ctx, ln)
}

// readPasswordLine reads the one stdin line the agent sends: 1-64 printable
// ASCII characters. The error never contains what was read.
func readPasswordLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	if err != nil {
		return "", errors.New("screen: no password on stdin")
	}
	pw := strings.TrimRight(string(line), "\r\n")
	if !printablePassword(pw) {
		return "", errors.New("screen: the password on stdin must be 1-64 printable ASCII characters")
	}
	return pw, nil
}

func cleanName(s string) string {
	b := make([]byte, 0, 32)
	for i := 0; i < len(s) && len(b) < 32; i++ {
		if s[i] >= 0x20 && s[i] < 0x7f {
			b = append(b, s[i])
		}
	}
	if len(b) == 0 {
		return "Cherry guest"
	}
	return string(b)
}

// lineWriter writes whole lines to the agent. Text from log messages may hold
// newlines (a client's error string): they become spaces, so no log text can
// ever pose as the protocol's "ready" or "input" lines, which carry no prefix.
type lineWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lineWriter) line(s string) {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	l.mu.Lock()
	defer l.mu.Unlock()
	io.WriteString(l.w, s+"\n")
}

// announcer turns "an authenticated client just injected input" into at most
// four "input" lines a second, written from its own goroutine so that an
// agent that stopped reading the pipe can never stall the injection itself.
type announcer struct {
	out  *lineWriter
	kick chan struct{}
	done chan struct{}
	mu   sync.Mutex
	last time.Time
}

func newAnnouncer(out *lineWriter) *announcer {
	a := &announcer{out: out, kick: make(chan struct{}, 1), done: make(chan struct{})}
	go func() {
		for {
			select {
			case <-a.kick:
				a.out.line("input")
			case <-a.done:
				return
			}
		}
	}()
	return a
}

func (a *announcer) stop() { close(a.done) }

func (a *announcer) announce() {
	a.mu.Lock()
	due := time.Since(a.last) >= 250*time.Millisecond
	if due {
		a.last = time.Now()
	}
	a.mu.Unlock()
	if due {
		select {
		case a.kick <- struct{}{}:
		default:
		}
	}
}

// announcing wraps the real InputSink: the announcement goes out BEFORE the
// input is injected, so the simulated user is already stepping aside when the
// analyst's first event lands.
type announcing struct {
	rfb.InputSink
	a *announcer
}

func (s announcing) Pointer(x, y int, buttons uint8) {
	s.a.announce()
	s.InputSink.Pointer(x, y, buttons)
}
func (s announcing) Key(sym uint32, down bool) { s.a.announce(); s.InputSink.Key(sym, down) }
