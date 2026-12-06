package web

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/anubhavg-icpl/cherry/internal/guestscreen"
	"github.com/anubhavg-icpl/cherry/internal/rfb"
)

const (
	rGuestA  = "10.77.2.10"
	rGuestB  = "10.77.2.99"
	rHost    = "10.77.2.1"
	rScreenW = 16
	rScreenH = 12
	rPass    = "Zk3!q9Rw"
)

// === the stand-in guest ===

// deskScreen is a 16x12 guest desktop; pixel (3, 2) is B=30 G=20 R=10.
type deskScreen struct{}

func (deskScreen) Capture([]byte) (rfb.Frame, error) {
	pix := make([]byte, 4*rScreenW*rScreenH)
	o := 4 * (2*rScreenW + 3)
	pix[o], pix[o+1], pix[o+2] = 30, 20, 10
	return rfb.Frame{W: rScreenW, H: rScreenH, Pix: pix}, nil
}

type inputSink struct {
	mu sync.Mutex
	ev []string
}

func (s *inputSink) Pointer(x, y int, b uint8) { s.add(fmt.Sprintf("ptr %d %d %d", b, x, y)) }
func (s *inputSink) Key(k uint32, down bool)   { s.add(fmt.Sprintf("key %v %x", down, k)) }
func (s *inputSink) add(e string)              { s.mu.Lock(); s.ev = append(s.ev, e); s.mu.Unlock() }
func (s *inputSink) wait(t *testing.T, n int) []string {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		s.mu.Lock()
		got := slices.Clone(s.ev)
		s.mu.Unlock()
		if len(got) >= n {
			return got
		}
	}
	t.Fatalf("input events %v, want %d", s.ev, n)
	return nil
}

// remote is a Cherry UI in remote-guest mode in front of a real RFB server
// standing in for the guest's screen server, with the guest bound to the run
// and its password reported. The Dialer's seam records every address it is
// asked for and connects to the stand-in.
type remote struct {
	*env
	base   string
	server string // the stand-in's real address
	sink   *inputSink
	mu     sync.Mutex
	dialed []string
	dialFn func(ctx context.Context, addr string) (net.Conn, error) // overrides the default stand-in
}

func newRemote(t *testing.T, serverPassword string) *remote {
	t.Helper()
	sink := &inputSink{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rs := &rfb.Server{Password: serverPassword, Source: deskScreen{}, Input: sink, MinFrameInterval: time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { rs.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	r := &remote{env: newEnv(t, fakeAI{}), sink: sink, server: ln.Addr().String()}
	r.srv.screenPoll = 10 * time.Millisecond
	r.srv.d.Screen = &guestscreen.Dialer{
		Store: r.st,
		Nets:  func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(rHost + "/24")} },
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			r.mu.Lock()
			r.dialed = append(r.dialed, addr)
			fn := r.dialFn
			r.mu.Unlock()
			if fn != nil {
				return fn(ctx, addr)
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", r.server)
		},
	}
	r.base = serveEnv(t, r.env)
	return r
}

// serveEnv serves e's UI on a loopback port, like vncServer in vnc_test.go.
func serveEnv(t *testing.T, e *env) string {
	t.Helper()
	ts := httptest.NewServer(e.srv)
	t.Cleanup(ts.Close)
	return ts.URL
}

// run starts a run, has guest claim it and (if pw != "") report the password.
func (r *remote) run(t *testing.T, guest, pw string) {
	t.Helper()
	r.st.Start()
	g := netip.MustParseAddr(guest)
	if _, _, err := r.st.Claim(g); err != nil {
		t.Fatal(err)
	}
	if pw != "" {
		if err := r.st.SetScreenFrom(g, pw); err != nil {
			t.Fatal(err)
		}
	}
}

func (r *remote) dials() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.dialed)
}

// === the page's side ===

// page is the Screen tab's side of /api/vnc: the bytes its VNC viewer sends
// and receives, spoken by hand so the test shares no code with the relay.
type page struct {
	t  *testing.T
	ws *websocket.Conn
	rx bytes.Buffer // everything the page has received
}

func dialPage(t *testing.T, base string, hdr map[string]string, path string) *page {
	t.Helper()
	cfg, err := websocket.NewConfig(strings.Replace(base, "http", "ws", 1)+path, base)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		cfg.Header.Set(k, v)
	}
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ws.PayloadType = websocket.BinaryFrame
	t.Cleanup(func() { ws.Close() })
	return &page{t: t, ws: ws}
}

func (p *page) read(n int) []byte {
	p.t.Helper()
	p.ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	b := make([]byte, n)
	if _, err := io.ReadFull(p.ws, b); err != nil {
		p.t.Fatalf("page read %d bytes: %v (got %q)", n, err, b)
	}
	p.rx.Write(b)
	return b
}

func (p *page) write(b ...byte) {
	p.t.Helper()
	if _, err := p.ws.Write(b); err != nil {
		p.t.Fatalf("page write: %v", err)
	}
}

// login does what static/index.html does up to ServerInit and returns the
// desktop's size and name.
func (p *page) login() (w, h int, name string) {
	p.t.Helper()
	if g := string(p.read(12)); g != "RFB 003.008\n" {
		p.t.Fatalf("greeting %q", g)
	}
	p.write([]byte("RFB 003.008\n")...)
	if types := p.read(2); !bytes.Equal(types, []byte{1, 1}) {
		p.t.Fatalf("the page was offered security types %v, want exactly [None]", types)
	}
	p.write(1)
	if res := p.read(4); !bytes.Equal(res, []byte{0, 0, 0, 0}) {
		p.t.Fatalf("security result % x", res)
	}
	p.write(1) // ClientInit
	h24 := p.read(24)
	name = string(p.read(int(binary.BigEndian.Uint32(h24[20:]))))
	return int(binary.BigEndian.Uint16(h24)), int(binary.BigEndian.Uint16(h24[2:])), name
}

// refusal reads what the page gets when there is no screen: the greeting,
// zero security types and a reason, then the end of the connection.
func (p *page) refusal() string {
	p.t.Helper()
	p.read(12)
	p.write([]byte("RFB 003.008\n")...)
	if n := p.read(1); n[0] != 0 {
		p.t.Fatalf("%d security types offered, want a refusal (0)", n[0])
	}
	reason := string(p.read(int(binary.BigEndian.Uint32(p.read(4)))))
	p.mustEnd(5*time.Second, "the refusal is the last thing the host says")
	return reason
}

// mustEnd fails unless the host closes the connection within d. A read that
// merely times out means the host left it open, which is the very failure the
// callers guard against: a bare "the read returned an error" would pass on it.
func (p *page) mustEnd(d time.Duration, why string) {
	p.t.Helper()
	p.ws.SetReadDeadline(time.Now().Add(d))
	n, err := p.ws.Read(make([]byte, 64))
	var ne net.Error
	switch {
	case err == nil:
		p.t.Fatalf("%d more bytes: %s", n, why)
	case errors.As(err, &ne) && ne.Timeout():
		p.t.Fatalf("still open after %v: %s", d, why)
	}
}

// === tests ===

// The whole remote Screen tab through the real stack: the page speaks plain
// RFB with no password, the host authenticates to the guest for it, frames
// come back and the page's pointer and keys reach the guest's input.
func TestRemoteScreenShowsTheGuestAndForwardsInputWithoutTheBrowserSeeingTheSecret(t *testing.T) {
	r := newRemote(t, rPass)
	r.run(t, rGuestA, rPass)
	p := dialPage(t, r.base, nil, "/api/vnc")
	w, h, name := p.login()
	if w != rScreenW || h != rScreenH || name != "Cherry guest" {
		t.Fatalf("ServerInit %dx%d %q", w, h, name)
	}
	p.write(3, 0, 0, 0, 0, 0, 0, rScreenW, 0, rScreenH) // full update request
	if head := p.read(4); head[0] != 0 || binary.BigEndian.Uint16(head[2:]) != 1 {
		t.Fatalf("update header % x", head)
	}
	rect := p.read(12)
	if binary.BigEndian.Uint16(rect[4:]) != rScreenW || binary.BigEndian.Uint16(rect[6:]) != rScreenH {
		t.Fatalf("rectangle % x", rect)
	}
	if px := p.read(4 * rScreenW * rScreenH)[4*(2*rScreenW+3):][:4]; !bytes.Equal(px, []byte{30, 20, 10, 0}) {
		t.Fatalf("pixel (3,2) = % x", px)
	}
	p.write(5, 1, 0, 7, 0, 9)          // left button down at (7, 9)
	p.write(4, 1, 0, 0, 0, 0, 0, 0x61) // 'a' down
	if got := r.sink.wait(t, 2); !slices.Equal(got, []string{"ptr 1 7 9", "key true 61"}) {
		t.Fatalf("guest input %v", got)
	}
	if bytes.Contains(p.rx.Bytes(), []byte(rPass)) {
		t.Fatal("the session password reached the browser side")
	}
}

// The SSRF boundary at the page's door: whatever the request says (query,
// headers), the host connects to the session's own guest on the screen port,
// and to nothing else.
func TestRemoteScreenDialsOnlyTheBoundGuestWhateverTheRequestSays(t *testing.T) {
	r := newRemote(t, rPass)
	r.run(t, rGuestA, rPass)
	for range 2 {
		p := dialPage(t, r.base, map[string]string{
			"X-Forwarded-For": rGuestB, "X-Real-Ip": "169.254.169.254", "Forwarded": "for=10.0.0.9", "X-Cherry-Guest": rGuestB,
		}, "/api/vnc?host=10.0.0.9&port=22&addr=169.254.169.254:80&guest="+rGuestB+"&ip="+rGuestB)
		p.login()
		p.ws.Close()
	}
	// The next run belongs to another guest; the old one is not dialled again.
	r.run(t, rGuestB, rPass)
	p := dialPage(t, r.base, nil, "/api/vnc")
	p.login()
	if got, want := r.dials(), []string{rGuestA + ":5900", rGuestA + ":5900", rGuestB + ":5900"}; !slices.Equal(got, want) {
		t.Fatalf("dialled %v, want %v", got, want)
	}
}

// Every way there can be no screen is said to the analyst, in the stream the
// page already reads, instead of leaving an empty canvas.
func TestRemoteScreenSaysWhyThereIsNoScreen(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(t *testing.T, r *remote)
		want  string
	}{
		{"no run", func(t *testing.T, r *remote) {}, "No analysis is running"},
		{"no guest yet", func(t *testing.T, r *remote) { r.st.Start() }, "no agent has picked it up"},
		{"guest without a screen server", func(t *testing.T, r *remote) { r.run(t, rGuestA, "") }, "has not reported a screen server"},
		{"nothing listening on the guest", func(t *testing.T, r *remote) {
			r.run(t, rGuestA, rPass)
			r.dialFn = func(context.Context, string) (net.Conn, error) {
				return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
			}
		}, "Nothing is listening on the guest's screen port 5900"},
		{"guest not answering at all", func(t *testing.T, r *remote) {
			r.run(t, rGuestA, rPass)
			r.dialFn = func(context.Context, string) (net.Conn, error) { return nil, context.DeadlineExceeded }
		}, "security group"},
		// The default branch shows the error's own text to the analyst, so
		// the errors the dialer builds must be free of the session password.
		{"a failure nobody planned for", func(t *testing.T, r *remote) {
			r.run(t, rGuestA, rPass)
			r.dialFn = func(context.Context, string) (net.Conn, error) { return nil, errors.New("boom") }
		}, "boom"},
		{"guest with another password", func(t *testing.T, r *remote) { r.run(t, rGuestA, "someone-else") }, "refused the session password"},
		{"guest outside the guest networks", func(t *testing.T, r *remote) { r.run(t, "192.168.9.9", rPass) }, "outside the guest networks"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newRemote(t, rPass)
			tt.setup(t, r)
			p := dialPage(t, r.base, nil, "/api/vnc")
			got := p.refusal()
			if !strings.Contains(got, tt.want) {
				t.Fatalf("reason %q, want it to contain %q", got, tt.want)
			}
			if strings.Contains(got, rPass) || strings.Contains(got, "someone-else") {
				t.Fatalf("reason %q shows a screen password to the browser", got)
			}
		})
	}
}

// Cherry authenticates to a guest's screen server or does not talk to it: a
// server that would let anyone in without a password gets nothing, not even
// the analyst's ClientInit.
func TestRemoteScreenNeverSpeaksToAServerWithoutPasswordAuth(t *testing.T) {
	r := newRemote(t, rPass)
	r.run(t, rGuestA, rPass)
	got := make(chan []byte, 1)
	r.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { // a server offering only security type None
			io.WriteString(b, "RFB 003.008\n")
			io.ReadFull(b, make([]byte, 12))
			b.Write([]byte{1, 1})
			b.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			rest, _ := io.ReadAll(b)
			got <- rest
			b.Close()
		}()
		return a, nil
	}
	p := dialPage(t, r.base, nil, "/api/vnc")
	if reason := p.refusal(); !strings.Contains(reason, "offers no password authentication") {
		t.Fatalf("reason %q", reason)
	}
	if rest := <-got; len(rest) != 0 {
		t.Fatalf("the host sent % x to a server without password authentication", rest)
	}
}

// A guest's screen must not outlive its run: the next run's guest is another
// machine, and a Screen tab left open must not keep driving the old one.
func TestRemoteScreenEndsWhenTheRunEnds(t *testing.T) {
	for name, end := range map[string]func(r *remote){
		"the run is stopped":                 func(r *remote) { r.st.Stop() },
		"the run is replaced by another one": func(r *remote) { r.run(t, rGuestB, rPass) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRemote(t, rPass)
			r.run(t, rGuestA, rPass)
			p := dialPage(t, r.base, nil, "/api/vnc")
			p.login()
			end(r)
			p.mustEnd(5*time.Second, "the run ended, so the screen must too")
		})
	}
}

// The remote screen is as sensitive as libvirt's: a page from another origin
// must not reach it.
func TestRemoteScreenRefusesOtherOrigins(t *testing.T) {
	r := newRemote(t, rPass)
	r.run(t, rGuestA, rPass)
	wsURL := strings.Replace(r.base, "http", "ws", 1) + "/api/vnc"
	for _, origin := range []string{"https://evil.example", "http://localhost:1", "null"} {
		if ws, err := websocket.Dial(wsURL, "", origin); err == nil {
			ws.Close()
			t.Errorf("origin %q accepted", origin)
		}
	}
	if d := r.dials(); len(d) != 0 {
		t.Fatalf("dialled %v for refused origins", d)
	}
}

// In remote mode the hypervisor's display address means nothing: a leftover
// VNCAddr (a VNC server on the analyst's own machine at 127.0.0.1:5901) must
// never be connected to on behalf of a remote guest.
func TestRemoteModeNeverFallsBackToTheLocalVNCAddress(t *testing.T) {
	r := newRemote(t, rPass)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	r.srv.d.VNCAddr = ln.Addr().String()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
			accepted <- struct{}{}
		}
	}()
	for _, setup := range []func(){func() {}, func() { r.run(t, rGuestA, rPass) }} { // no run, then a run
		setup()
		p := dialPage(t, r.base, nil, "/api/vnc")
		p.ws.SetReadDeadline(time.Now().Add(5 * time.Second))
		io.ReadFull(p.ws, make([]byte, 12)) // the greeting; a relay that went to VNCAddr has none, and the check below says why
		p.ws.Close()
	}
	select {
	case <-accepted:
		t.Fatal("the relay connected to VNCAddr in remote mode")
	case <-time.After(300 * time.Millisecond):
	}
}

// A guest with no screen to give fails the same way on every tick of a run
// that may last an hour: the log says it once per cause, and again when a
// failure comes back after a success.
func TestScreenshotFailureIsLoggedOncePerCause(t *testing.T) {
	e := newEnv(t, fakeAI{})
	var mu sync.Mutex
	var logs []string
	e.srv.d.Logf = func(f string, a ...any) { mu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); mu.Unlock() }
	e.vm.shotErr = func(n int32) error {
		switch {
		case n <= 4, n >= 13 && n <= 20:
			return fmt.Errorf("no screen server")
		case n <= 8:
			return fmt.Errorf("connection refused")
		}
		return nil
	}
	if rec := e.do(upload(t, "win10", "a.zip", []byte("1"))); rec.Code != 200 {
		t.Fatalf("run: %d", rec.Code)
	}
	for end := time.Now().Add(5 * time.Second); e.vm.shots.Load() < 24 && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
	}
	mu.Lock()
	defer mu.Unlock()
	var got []string
	for _, l := range logs {
		if strings.Contains(l, "web: screenshot:") {
			got = append(got, l)
		}
	}
	want := []string{"web: screenshot: no screen server", "web: screenshot: connection refused", "web: screenshot: no screen server"}
	if !slices.Equal(got, want) {
		t.Fatalf("screenshot failures logged as %q, want %q", got, want)
	}
}
