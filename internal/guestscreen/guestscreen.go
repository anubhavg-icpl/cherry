// Package guestscreen is how the host reaches a remote guest's screen server
// (#40, #44). It decides WHERE to dial from the session store alone, dials,
// authenticates with the session's password, and hands the connection to the
// Screen tab's relay (internal/web/screen.go) or turns one frame into a PNG
// for replay screenshots (cmd/cherry/remote.go).
//
// Invariants:
//   - The ONLY address ever dialled is the guest bound to the running session
//     (session.Store.Screen) on config.ScreenPort. Nothing from a request, a
//     header, a query string or the guest's own reports can change it: the
//     guest's POST /api/screen carries a password and nothing else. This is
//     the feature's SSRF boundary, which is why both consumers go through
//     Dialer instead of dialling themselves.
//   - That guest must lie inside the guest networks and must not be the
//     host's own address in them; unknown networks fail closed.
//   - The password never leaves this package: Open returns a connection that
//     has already authenticated (rfb.Authenticate; never security type None).
package guestscreen

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/rfb"
	"github.com/anubhavg-icpl/cherry/internal/session"
)

// Why the host has no screen to dial. Explain words them for the analyst.
var (
	ErrNoRun = errors.New("guestscreen: no analysis is running")
	// ErrNoGuest: a run started, but no guest has picked it up.
	ErrNoGuest = errors.New("guestscreen: the run has no guest yet")
	// ErrNoScreen: a guest is bound but has reported no screen server.
	ErrNoScreen = errors.New("guestscreen: the guest has not reported a screen server")
	// ErrOutsideNets: the bound guest is not on a guest network; refused, not dialled.
	ErrOutsideNets = errors.New("guestscreen: the session's guest is outside the guest networks")
)

const (
	dialTimeout = 5 * time.Second
	authTimeout = 10 * time.Second
)

// Dialer opens the running session's guest screen. The zero value is not
// usable: Store and Nets are required.
type Dialer struct {
	Store *session.Store
	// Nets are the guest networks as machines.GuestNets reports them (the
	// host's address with the network's length).
	Nets func() []netip.Prefix
	// Dial opens the TCP connection; nil = net.Dialer. A test seam: the
	// address it receives is always the bound guest on config.ScreenPort.
	Dial func(ctx context.Context, addr string) (net.Conn, error)
}

// target is where to dial and the password for it.
func (d *Dialer) target() (addr string, sc session.Screen, err error) {
	sc, ok := d.Store.Screen()
	if !ok {
		switch _, active := d.Store.Current(); {
		case !active:
			return "", sc, ErrNoRun
		case !d.Store.Guest().IsValid():
			return "", sc, ErrNoGuest
		}
		return "", sc, ErrNoScreen
	}
	if err := d.insideNets(sc.Guest); err != nil {
		return "", sc, err
	}
	return net.JoinHostPort(sc.Guest.String(), strconv.Itoa(config.ScreenPort)), sc, nil
}

func (d *Dialer) insideNets(guest netip.Addr) error {
	var nets []netip.Prefix
	if d.Nets != nil {
		nets = d.Nets()
	}
	inside := false
	for _, p := range nets {
		if p.Addr() == guest { // the host's own address in the network
			return ErrOutsideNets
		}
		inside = inside || p.Contains(guest)
	}
	if !inside {
		return ErrOutsideNets
	}
	return nil
}

// Open dials the running session's guest and authenticates, returning the
// connection (positioned at the RFB ClientInit) and the session it belongs
// to. ctx bounds the dial and the handshake; the returned connection has no
// deadline and the caller closes it.
func (d *Dialer) Open(ctx context.Context) (c net.Conn, sessionID string, err error) {
	addr, sc, err := d.target()
	if err != nil {
		return nil, "", err
	}
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	if d.Dial != nil {
		c, err = d.Dial(dctx, addr)
	} else {
		c, err = (&net.Dialer{}).DialContext(dctx, "tcp", addr)
	}
	if err != nil {
		return nil, "", fmt.Errorf("guestscreen: dial %s: %w", addr, err)
	}
	deadline := time.Now().Add(authTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	c.SetDeadline(deadline)
	// The closure gets a variable of its own, never the named result c: it can
	// still be running after this function has returned its error (the context
	// ending races the handshake's own failure), and that return overwrites c
	// with nil. Capturing c is a data race and a nil dereference that kills the
	// process (TestOpenFailingAsTheContextEndsDoesNotRaceItsOwnReturn).
	conn := c
	stop := context.AfterFunc(ctx, func() { conn.Close() }) // a cancelled ctx must not wait for the deadline
	err = rfb.Authenticate(c, sc.Password.Reveal())
	if !stop() && err == nil { // ctx ended while authenticating: the connection is closed or closing
		err = ctx.Err()
	}
	if err != nil {
		c.Close()
		return nil, "", fmt.Errorf("guestscreen: %s: %w", addr, err)
	}
	c.SetDeadline(time.Time{})
	return c, sc.Session, nil
}

// Running reports whether sessionID is still the running session: the relay
// stops serving a screen when its run ends.
func (d *Dialer) Running(sessionID string) bool {
	id, active := d.Store.Current()
	return active && id == sessionID
}

// GrabPNG returns one frame of the guest's screen as a PNG (replay
// screenshots, web/run.go's screenshot loop).
func (d *Dialer) GrabPNG(ctx context.Context) ([]byte, error) {
	c, _, err := d.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dl := time.Now().Add(20 * time.Second)
	if cd, ok := ctx.Deadline(); ok && cd.Before(dl) {
		dl = cd
	}
	c.SetDeadline(dl)
	defer context.AfterFunc(ctx, func() { c.Close() })()
	in, err := rfb.Start(c)
	if err != nil {
		return nil, err
	}
	img, err := rfb.Screenshot(c, in)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Explain turns an error from Open or GrabPNG into a sentence for the
// analyst. Text that came from the guest is cleaned first: it is shown, never
// trusted.
func Explain(err error) string {
	var (
		refused *rfb.RefusedError
		noPW    *rfb.NoPasswordAuthError
		netErr  net.Error
	)
	port := strconv.Itoa(config.ScreenPort)
	switch {
	case errors.Is(err, ErrNoRun):
		return "No analysis is running. Start a run, then open this tab."
	case errors.Is(err, ErrNoGuest):
		return "The run has no guest yet: no agent has picked it up. Check that the guest is up and its agent is running."
	case errors.Is(err, ErrNoScreen):
		return "The guest has not reported a screen server (yet). A Windows guest needs its agent installed with the screen option, and a Linux guest an image that runs a VNC server; see docs/REMOTE-GUESTS.md."
	case errors.Is(err, ErrOutsideNets):
		return "The session's guest is outside the guest networks; Cherry will not connect to it."
	case errors.Is(err, rfb.ErrAuthFailed):
		return "The guest's screen server refused the session password. Its agent may have restarted the screen server; reload the tab in a few seconds."
	case errors.As(err, &refused):
		return "The guest's screen server refused the connection: " + clean(refused.Reason) + "."
	case errors.As(err, &noPW):
		return "The guest's screen server offers no password authentication, and Cherry never connects without one; see docs/REMOTE-GUESTS.md."
	case errors.Is(err, syscall.ECONNREFUSED):
		return "Nothing is listening on the guest's screen port " + port + ": its screen server is not running."
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "The guest did not answer on port " + port + ". Check that its security group lets the host connect to that port, and that the guest's firewall allows it."
	}
	return "Could not reach the guest's screen: " + clean(err.Error()) + "."
}

// clean makes guest-supplied text safe to show on one line: printable ASCII
// only, bounded.
func clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case b.Len() >= 200:
			return strings.TrimRight(b.String(), ". ") + "..."
		case r >= 0x20 && r < 0x7f:
			b.WriteRune(r)
		default:
			b.WriteByte('?')
		}
	}
	return strings.TrimRight(b.String(), ". ")
}
