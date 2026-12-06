package guestscreen

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/color"
	"image/png"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/rfb"
	"github.com/anubhavg-icpl/cherry/internal/session"
)

const (
	guestA = "10.77.2.10"
	guestB = "10.77.2.99"
	hostIP = "10.77.2.1"
	pw     = "Zk3!q9Rw"
)

// screen is a 32x20 desktop with a recognisable pixel at (3, 4).
type screen struct{}

func (screen) Capture([]byte) (rfb.Frame, error) {
	const w, h = 32, 20
	pix := make([]byte, 4*w*h)
	o := 4 * (4*w + 3)
	pix[o], pix[o+1], pix[o+2] = 30, 20, 10 // B, G, R
	return rfb.Frame{W: w, H: h, Pix: pix}, nil
}

// lab is a session store with guestA bound and its screen password
// reported, a real RFB server, and a Dialer whose seam records every address
// it was asked to dial and connects to that server instead.
type lab struct {
	st     *session.Store
	d      *Dialer
	mu     sync.Mutex
	dialed []string
}

func newLab(t *testing.T, serverPassword string) *lab {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &rfb.Server{Password: serverPassword, Source: screen{}, MinFrameInterval: time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	l := &lab{st: session.NewStore(t.TempDir())}
	l.d = &Dialer{
		Store: l.st,
		Nets:  func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(hostIP + "/24")} },
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			l.mu.Lock()
			l.dialed = append(l.dialed, addr)
			l.mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		},
	}
	return l
}

func (l *lab) addrs() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.dialed...)
}

// run starts a session, has guest claim it and report the password.
func (l *lab) run(t *testing.T, guest string) {
	t.Helper()
	l.st.Start()
	g := netip.MustParseAddr(guest)
	if _, _, err := l.st.Claim(g); err != nil {
		t.Fatal(err)
	}
	if err := l.st.SetScreenFrom(g, pw); err != nil {
		t.Fatal(err)
	}
}

// The SSRF boundary of the feature: whatever else is going on, the host
// dials the session's own guest on the fixed screen port, and a later
// session's guest on its own address, never a stale one.
func TestDialsOnlyTheBoundGuestOnTheScreenPort(t *testing.T) {
	l := newLab(t, pw)
	l.run(t, guestA)
	c, _, err := l.d.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	l.run(t, guestB) // the next run, another guest
	if c, _, err = l.d.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if got := l.addrs(); fmt.Sprint(got) != "["+guestA+":5900 "+guestB+":5900]" {
		t.Fatalf("dialled %v, want only each run's own guest on 5900", got)
	}
}

// Nothing is dialled until a guest is bound AND has reported a screen: each
// state says what is missing instead.
func TestNeverDialsBeforeThereIsABoundGuestWithAScreen(t *testing.T) {
	l := newLab(t, pw)
	if _, _, err := l.d.Open(context.Background()); !errors.Is(err, ErrNoRun) {
		t.Fatalf("no run: %v", err)
	}
	l.st.Start()
	if _, _, err := l.d.Open(context.Background()); !errors.Is(err, ErrNoGuest) {
		t.Fatalf("unclaimed run: %v", err)
	}
	l.st.Claim(netip.MustParseAddr(guestA))
	if _, _, err := l.d.Open(context.Background()); !errors.Is(err, ErrNoScreen) {
		t.Fatalf("bound guest without a screen: %v", err)
	}
	l.st.Stop()
	if _, _, err := l.d.Open(context.Background()); !errors.Is(err, ErrNoRun) {
		t.Fatalf("stopped run: %v", err)
	}
	if got := l.addrs(); len(got) != 0 {
		t.Fatalf("dialled %v with nothing to dial", got)
	}
}

// Defence in depth behind the guest API's netguard: even a binding that
// somehow names an address off the guest networks, or the host itself, is not
// connected to.
func TestRefusesAGuestOutsideTheGuestNetworksOrTheHostItself(t *testing.T) {
	for name, guest := range map[string]string{"another network": "192.168.9.9", "the cloud metadata address": "169.254.169.254", "the host itself": hostIP} {
		l := newLab(t, pw)
		l.run(t, guest)
		if _, _, err := l.d.Open(context.Background()); !errors.Is(err, ErrOutsideNets) {
			t.Errorf("%s: %v, want ErrOutsideNets", name, err)
		}
		if got := l.addrs(); len(got) != 0 {
			t.Errorf("%s: dialled %v", name, got)
		}
	}
	// Unknown networks fail closed.
	l := newLab(t, pw)
	l.run(t, guestA)
	l.d.Nets = nil
	if _, _, err := l.d.Open(context.Background()); !errors.Is(err, ErrOutsideNets) {
		t.Errorf("no networks configured: %v, want ErrOutsideNets", err)
	}
}

func TestGrabPNGReturnsADecodablePNGOfTheGuestScreen(t *testing.T) {
	l := newLab(t, pw)
	l.run(t, guestA)
	b, err := l.d.GrabPNG(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("not a PNG: %v", err)
	}
	if r := img.Bounds(); r.Dx() != 32 || r.Dy() != 20 {
		t.Fatalf("bounds %v", r)
	}
	if got := color.RGBAModel.Convert(img.At(3, 4)); got != (color.RGBA{10, 20, 30, 255}) {
		t.Fatalf("pixel (3,4) = %v, want {10 20 30 255}", got)
	}
}

// A guest whose screen server was restarted with another password (or a
// stranger squatting on the port) is told apart from "not running".
func TestAWrongPasswordIsReportedAsSuch(t *testing.T) {
	l := newLab(t, "a-different-password")
	l.run(t, guestA)
	_, _, err := l.d.Open(context.Background())
	if !errors.Is(err, rfb.ErrAuthFailed) {
		t.Fatalf("Open = %v, want rfb.ErrAuthFailed", err)
	}
	if !strings.Contains(Explain(err), "refused the session password") {
		t.Fatalf("explained as %q", Explain(err))
	}
}

// A guest that accepts and then goes quiet must not hold the Screen tab or
// the screenshot loop: the context ends the handshake.
func TestOpenStopsWhenTheContextEnds(t *testing.T) {
	// Two ways a context ends. A deadline is also set on the connection; a
	// cancellation (the analyst closes the tab, the host shuts down) reaches
	// the handshake only through the close that Open arranges for it.
	for name, mk := range map[string]func() (context.Context, context.CancelFunc){
		"deadline": func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 150*time.Millisecond)
		},
		"cancellation": func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(150*time.Millisecond, cancel)
			return ctx, cancel
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, pw)
			l.run(t, guestA)
			l.d.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
				a, b := net.Pipe() // nobody ever answers on b
				t.Cleanup(func() { a.Close(); b.Close() })
				return a, nil
			}
			ctx, cancel := mk()
			defer cancel()
			start := time.Now()
			if _, _, err := l.d.Open(ctx); err == nil {
				t.Fatal("Open succeeded against a silent guest")
			}
			if d := time.Since(start); d > 3*time.Second {
				t.Fatalf("Open took %v to give up on a 150ms context", d)
			}
		})
	}
}

// hangsUpAsTheContextEnds is a connection whose handshake read fails by
// itself at the very moment the context ends, with nothing ordering the two:
// what happens when a deadline expires on the connection and on the context
// at once, or the analyst closes the tab as the guest drops the connection.
type hangsUpAsTheContextEnds struct {
	net.Conn
	end    context.CancelFunc
	closed chan struct{} // one value per Close
}

func (h *hangsUpAsTheContextEnds) Read([]byte) (int, error) {
	h.end()
	return 0, errors.New("the guest hung up")
}

func (h *hangsUpAsTheContextEnds) Close() error {
	h.closed <- struct{}{}
	return h.Conn.Close()
}

// Open has the context close the connection from a goroutine that may still be
// running when Open has returned its error. That goroutine must not read
// Open's named results: the return overwrites the connection with nil, which
// is a data race (it flaked the suite one run in 25 under -race, on a
// deadline expiring on both the connection and the context) and, when the
// goroutine is the late one, a nil dereference that kills the process.
func TestOpenFailingAsTheContextEndsDoesNotRaceItsOwnReturn(t *testing.T) {
	l := newLab(t, pw)
	l.run(t, guestA)
	for i := 0; i < 20; i++ { // the detector must see the goroutine's read: repeat so it does
		ctx, end := context.WithCancel(context.Background())
		a, b := net.Pipe()
		h := &hangsUpAsTheContextEnds{Conn: a, end: end, closed: make(chan struct{}, 2)}
		l.d.Dial = func(context.Context, string) (net.Conn, error) { return h, nil }
		if _, _, err := l.d.Open(ctx); err == nil {
			t.Fatal("Open succeeded on a connection that hung up")
		}
		for n := 0; n < 2; n++ { // Open closes the failed connection, and so does the context
			select {
			case <-h.closed:
			case <-time.After(5 * time.Second):
				t.Fatalf("the connection was closed %d times, want 2 (Open's and the context's)", n)
			}
		}
		end()
		b.Close()
	}
}

func TestRunningTracksTheSession(t *testing.T) {
	l := newLab(t, pw)
	l.run(t, guestA)
	_, id, err := l.d.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !l.d.Running(id) {
		t.Fatal("the run is running")
	}
	l.st.Stop()
	if l.d.Running(id) {
		t.Fatal("a stopped run is reported running")
	}
	l.st.Start()
	if l.d.Running(id) {
		t.Fatal("a new run is reported as the old one")
	}
}

// What the analyst reads when the screen is not there; guest-written text is
// shown cleaned and bounded.
func TestExplainSaysWhyInTheAnalystsTerms(t *testing.T) {
	tooLong := strings.Repeat("x", 500)
	for _, tt := range []struct {
		err  error
		want string
	}{
		{ErrNoRun, "No analysis is running"},
		{ErrNoGuest, "no agent has picked it up"},
		{ErrNoScreen, "has not reported a screen server"},
		{ErrOutsideNets, "outside the guest networks"},
		{fmt.Errorf("x: %w", rfb.ErrAuthFailed), "refused the session password"},
		{&rfb.RefusedError{Reason: "no desktop session"}, "refused the connection: no desktop session."},
		{&rfb.NoPasswordAuthError{Offered: []byte{1}}, "never connects without one"},
		{fmt.Errorf("dial: %w", syscall.ECONNREFUSED), "Nothing is listening on the guest's screen port 5900"},
		{fmt.Errorf("dial: %w", context.DeadlineExceeded), "security group"},
		{errors.New("something odd"), "Could not reach the guest's screen: something odd."},
	} {
		if got := Explain(tt.err); !strings.Contains(got, tt.want) {
			t.Errorf("Explain(%v) = %q, want it to contain %q", tt.err, got, tt.want)
		}
	}
	got := Explain(&rfb.RefusedError{Reason: "bad\x1b[31m\nreason" + tooLong})
	if strings.ContainsAny(got, "\x1b\n") || len(got) > 400 {
		t.Errorf("guest text not cleaned or bounded: %q", got)
	}
}
