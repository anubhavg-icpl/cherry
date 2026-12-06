// x11vnc_test.go: the host path against a REAL third-party VNC server, the one
// docs/REMOTE-GUESTS.md recommends for a Linux desktop image. Our own RFB
// server only proves we speak what we wrote; x11vnc proves we speak what the
// world speaks: its version and security negotiation with a password file, and
// the pixels it converts into our client's format.
//
// x11vnc serves a raw framebuffer FILE here (-rawfb), so no X server runs and
// nothing on the machine's own desktop is read. Skipped without x11vnc on PATH,
// or when it cannot start (it needs no display for this, but a stripped build
// might). The Dial seam rewrites the dialled guest address to x11vnc's
// loopback port; the address check itself is TestDialsOnlyTheBoundGuest....
package guestscreen

import (
	"bytes"
	"context"
	"errors"
	"image/png"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/rfb"
	"github.com/anubhavg-icpl/cherry/internal/session"
)

func TestHostGrabsAScreenshotFromARealX11vnc(t *testing.T) {
	bin, err := exec.LookPath("x11vnc")
	if err != nil {
		t.Skip("no x11vnc on PATH")
	}
	dir := t.TempDir()
	const w, h = 64, 48
	fb := make([]byte, 4*w*h) // B, G, R, X: x11vnc's default 32-bit raw layout
	put := func(x, y int, r, g, b byte) { o := 4 * (y*w + x); fb[o], fb[o+1], fb[o+2] = b, g, r }
	put(3, 2, 255, 0, 0)
	put(10, 20, 0, 255, 0)
	put(63, 47, 0, 0, 255)
	if err := os.WriteFile(filepath.Join(dir, "fb.raw"), fb, 0o600); err != nil {
		t.Fatal(err)
	}
	// The same first line the agent's -screen-password-file reads and reports.
	if err := os.WriteFile(filepath.Join(dir, "vnc-password"), []byte(pw+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "-norc", "-nopw", "-forever", "-shared", "-noxdamage",
		"-nocursor", // else x11vnc paints its own arrow into the picture, over pixels (0,0) and (3,2)
		"-rawfb", "file:"+filepath.Join(dir, "fb.raw")+"@64x48x32",
		"-listen", "127.0.0.1", "-rfbport", strconv.Itoa(port),
		"-passwdfile", filepath.Join(dir, "vnc-password"))
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir} // no DISPLAY: never the analyst's own desktop
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Skipf("x11vnc did not start: %v", err)
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	t.Cleanup(func() { cancel(); <-exited })
	for up := false; !up; time.Sleep(50 * time.Millisecond) {
		select {
		case <-exited:
			t.Skipf("x11vnc exited before listening (a build without rawfb?): %s", out.String())
		default:
		}
		if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second); err == nil {
			c.Close()
			up = true
		}
	}

	grabber := func(password string) *Dialer {
		st := session.NewStore(t.TempDir())
		st.Start()
		g := netip.MustParseAddr(guestA)
		if _, _, err := st.Claim(g); err != nil {
			t.Fatal(err)
		}
		if err := st.SetScreenFrom(g, password); err != nil {
			t.Fatal(err)
		}
		return &Dialer{
			Store: st,
			Nets:  func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(hostIP + "/24")} },
			Dial: func(ctx context.Context, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			},
		}
	}

	gctx, gcancel := context.WithTimeout(ctx, 20*time.Second)
	defer gcancel()
	b, err := grabber(pw).GrabPNG(gctx)
	if err != nil {
		t.Fatalf("GrabPNG from x11vnc: %v\nx11vnc said:\n%s", err, out.String())
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("not a PNG: %v", err)
	}
	if img.Bounds().Dx() != w || img.Bounds().Dy() != h {
		t.Fatalf("screenshot is %v, want %dx%d", img.Bounds(), w, h)
	}
	for _, p := range []struct {
		x, y    int
		r, g, b uint32
	}{{3, 2, 255, 0, 0}, {10, 20, 0, 255, 0}, {63, 47, 0, 0, 255}, {0, 0, 0, 0, 0}} {
		r, g, bl, _ := img.At(p.x, p.y).RGBA()
		if r>>8 != p.r || g>>8 != p.g || bl>>8 != p.b {
			t.Errorf("pixel (%d,%d) = %d %d %d, want %d %d %d", p.x, p.y, r>>8, g>>8, bl>>8, p.r, p.g, p.b)
		}
	}

	if _, err := grabber("not-it-xx").GrabPNG(gctx); !errors.Is(err, rfb.ErrAuthFailed) {
		t.Fatalf("GrabPNG with the wrong password: %v, want ErrAuthFailed", err)
	}
}
