package main

import (
	"bytes"
	"context"
	"image/color"
	"image/png"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/rfb"
	"github.com/anubhavg-icpl/cherry/internal/session"
)

// deskSource is a 24x16 guest desktop with a recognisable pixel at (5, 6).
type deskSource struct{}

func (deskSource) Capture([]byte) (rfb.Frame, error) {
	pix := make([]byte, 4*24*16)
	o := 4 * (6*24 + 5)
	pix[o], pix[o+1], pix[o+2] = 3, 2, 1 // B, G, R
	return rfb.Frame{W: 24, H: 16, Pix: pix}, nil
}

// remoteWithScreen is remote mode as main builds it (withScreen), with the
// guest's screen server stood in for by a real RFB server and the dial seam
// recording what it was asked to connect to.
func remoteWithScreen(t *testing.T, password string) (r remoteGuests, st *session.Store, dialed *[]string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &rfb.Server{Password: password, Source: deskSource{}, MinFrameInterval: time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	st = session.NewStore(t.TempDir())
	r, ok, err := remoteFromEnv(func(k string) string {
		return map[string]string{"CHERRY_REMOTE_IFACE": "ens6", "CHERRY_REMOTE_NET": "10.77.2.0/24", "CHERRY_REMOTE_HOST_IP": "10.77.2.1"}[k]
	})
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	r = r.withScreen(st)
	dialed = new([]string)
	r.screen.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
		*dialed = append(*dialed, addr)
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
	return r, st, dialed
}

// #40: a remote guest had no replay screenshots at all (Screenshot returned
// errRemote). Now the loop's grab is a PNG of the guest's own desktop.
func TestRemoteScreenshotIsAPNGOfTheGuestDesktop(t *testing.T) {
	r, st, dialed := remoteWithScreen(t, "Zk3!q9Rw")
	st.Start()
	guest := netip.MustParseAddr("10.77.2.10")
	st.Claim(guest)
	st.SetScreenFrom(guest, "Zk3!q9Rw")
	b, err := r.Screenshot("win10")
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("not a PNG: %v", err)
	}
	if bb := img.Bounds(); bb.Dx() != 24 || bb.Dy() != 16 {
		t.Fatalf("bounds %v", bb)
	}
	if got := color.RGBAModel.Convert(img.At(5, 6)); got != (color.RGBA{1, 2, 3, 255}) {
		t.Fatalf("pixel (5,6) = %v, want {1 2 3 255}", got)
	}
	if len(*dialed) != 1 || (*dialed)[0] != "10.77.2.10:5900" {
		t.Fatalf("dialled %v, want only the bound guest on the screen port", *dialed)
	}
}

// Before the guest has a screen to show, the loop gets an error that says
// why, and nothing is dialled.
func TestRemoteScreenshotWithoutAGuestScreenSaysWhyAndDialsNothing(t *testing.T) {
	r, st, dialed := remoteWithScreen(t, "Zk3!q9Rw")
	if _, err := r.Screenshot("win10"); err == nil || !strings.Contains(err.Error(), "no analysis is running") {
		t.Fatalf("no run: %v", err)
	}
	st.Start()
	st.Claim(netip.MustParseAddr("10.77.2.10"))
	if _, err := r.Screenshot("win10"); err == nil || !strings.Contains(err.Error(), "has not reported a screen server") {
		t.Fatalf("bound guest, no screen: %v", err)
	}
	if len(*dialed) != 0 {
		t.Fatalf("dialled %v with no screen to dial", *dialed)
	}
	// A Dialer-less value (remoteFromEnv's own result) keeps the old answer.
	if _, err := (remoteGuests{}).Screenshot("win10"); err == nil {
		t.Fatal("Screenshot without a Dialer succeeded")
	}
}

// Mode wiring: libvirt shows the VM's loopback display and nothing else;
// remote guests show their own screens and never the loopback display,
// which on an analyst's machine may be an unrelated VNC server.
func TestRemoteModeShowsTheGuestScreenNotTheLoopbackDisplay(t *testing.T) {
	r, _, _ := remoteWithScreen(t, "x")
	w := screenFor(r)
	if w.vncAddr != "" || w.dialer != r.screen || w.dialer == nil || w.port != config.ScreenPort {
		t.Fatalf("remote wiring %+v", w)
	}
	w = screenFor(offlineVM{})
	if w.vncAddr != "127.0.0.1:5901" || w.dialer != nil || w.port != 0 {
		t.Fatalf("libvirt wiring %+v", w)
	}
}
