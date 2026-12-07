package rfb

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/png"
	"math"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// === the screen server's zlib encoding ===

// The page inflates every zlib rectangle of a connection on ONE stream (a
// DecompressionStream cannot be restarted). A server that began a new zlib
// stream per rectangle, or did not flush at the end of one, looks fine to a
// client that inflates each rectangle on its own and corrupts the second
// rectangle of every connection for the page. The reference inflater keeps one
// stream over the first frame, incremental updates, and a resize.
func TestZlibRectanglesShareOneStreamAcrossUpdates(t *testing.T) {
	screen := newFakeScreen(64, 48)
	_, addr := startServer(t, screen, nil)
	c := dial(t, addr)
	c.open()
	c.setEncodings(encZlib, encRaw, 1, encDesktopSize) // the page's list

	c.request(false, 0, 0, 64, 48)
	first := c.update(32)
	if len(first) != 1 || first[0].enc != encZlib || first[0].w != 64 || first[0].h != 48 {
		t.Fatalf("first update %+v, want one zlib rectangle of the whole screen", first)
	}
	wantFormula(t, first[0])

	// Two incremental updates, each one changed pixel, after the first on the same stream.
	for i, p := range []struct{ x, y int }{{9, 11}, {40, 30}} {
		screen.set(p.x, p.y, 250, byte(i), 2)
		c.request(true, 0, 0, 64, 48)
		got := c.update(32)
		if len(got) != 1 || got[0].enc != encZlib || got[0].x != p.x || got[0].y != p.y || got[0].w != 1 || got[0].h != 1 ||
			!bytes.Equal(got[0].pix, []byte{2, byte(i), 250, 0}) {
			t.Fatalf("incremental update %d: %+v", i, got)
		}
	}

	// A resize is announced without pixels; the frame at the new size continues the stream.
	screen.resize(48, 36)
	c.request(true, 0, 0, 64, 48)
	if got := c.update(32); len(got) != 1 || got[0].enc != encDesktopSize || got[0].w != 48 || got[0].h != 36 {
		t.Fatalf("resize announcement %+v", got)
	}
	c.request(false, 0, 0, 48, 36)
	after := c.update(32)
	if len(after) != 1 || after[0].enc != encZlib || after[0].w != 48 || after[0].h != 36 {
		t.Fatalf("frame after the resize %+v", after)
	}
	wantFormula(t, after[0])
}

// wantFormula checks every pixel of a rectangle against the fake screen's
// formula (pixelAt), B, G, R and a zero byte.
func wantFormula(t *testing.T, r gotRect) {
	t.Helper()
	if len(r.pix) != 4*r.w*r.h {
		t.Fatalf("rectangle %d,%d %dx%d has %d pixel bytes", r.x, r.y, r.w, r.h, len(r.pix))
	}
	for row := range r.h {
		for col := range r.w {
			b, g, rd := pixelAt(r.x+col, r.y+row)
			if got := r.pix[4*(row*r.w+col):][:4]; !bytes.Equal(got, []byte{b, g, rd, 0}) {
				t.Fatalf("pixel (%d,%d) = % x, want % x", r.x+col, r.y+row, got, []byte{b, g, rd, 0})
			}
		}
	}
}

// One big rectangle shows nothing until its last byte and makes the page
// buffer a whole screen: a full frame goes out as bands. The bands must tile
// the screen exactly once, or the picture has a hole or a seam.
func TestAFullFrameGoesOutAsZlibBandsThatTileTheScreenOnce(t *testing.T) {
	const w, h = 1000, 400 // 4000 bytes a row: 32 rows to a 128 KiB band, 12 full bands and one of 16 rows
	_, addr := startServer(t, newFakeScreen(w, h), nil)
	c := dial(t, addr)
	c.open()
	c.setEncodings(encZlib)
	c.request(false, 0, 0, w, h)
	rects := c.update(32)
	if len(rects) != 13 {
		t.Fatalf("%d rectangles, want 13", len(rects))
	}
	y := 0
	for i, r := range rects {
		if r.enc != encZlib || r.x != 0 || r.w != w || r.y != y || len(r.pix) > zlibBandRaw {
			t.Fatalf("band %d is %+v at row %d (%d pixel bytes, limit %d)", i, gotRect{x: r.x, y: r.y, w: r.w, h: r.h, enc: r.enc}, y, len(r.pix), zlibBandRaw)
		}
		wantFormula(t, r)
		y += r.h
	}
	if y != h {
		t.Fatalf("the bands end at row %d of %d", y, h)
	}
}

// RFC 6143 7.5.2: the encodings are listed in the client's order of
// preference. A client that lists Raw first wants Raw, even if it can also
// inflate; one that lists zlib, alone or after encodings the server lacks,
// gets zlib.
func TestTheClientsOrderOfPreferenceDecidesBetweenRawAndZlib(t *testing.T) {
	_, addr := startServer(t, newFakeScreen(16, 8), nil)
	for _, tt := range []struct {
		name string
		encs []int32
		want int32
	}{
		{"zlib then raw", []int32{encZlib, encRaw}, encZlib},
		{"zlib alone", []int32{encZlib}, encZlib},
		{"zlib after encodings this server lacks", []int32{16, 7, encZlib}, encZlib},
		{"raw then zlib", []int32{encRaw, encZlib}, encRaw},
		{"none", nil, encRaw},
	} {
		c := dial(t, addr)
		c.open()
		c.setEncodings(tt.encs...)
		c.request(false, 0, 0, 16, 8)
		if rects := c.update(32); len(rects) != 1 || rects[0].enc != tt.want {
			var got []int32
			for _, r := range rects {
				got = append(got, r.enc)
			}
			t.Errorf("%s: the rectangles' encodings are %v, want one of %d", tt.name, got, tt.want)
		}
	}
}

// === the compression itself: real desktops ===

// desktop is a screenshot of a real guest from docs/screenshots.
type desktop struct {
	name string
	file string
	crop image.Rectangle // empty: the whole image
}

var desktops = []desktop{
	{"Linux XFCE guest, 800x600 (the host's own screenshot of it)", "screen-linux.png", image.Rectangle{}},
	// The Screen tab as a browser showed it: only the guest canvas, which the
	// page had scaled to 89%, so it compresses a little worse than the native frame.
	{"Windows Server 2025 guest, 713x535 (its canvas in the Screen tab)", "screen-windows.png", image.Rect(25, 200, 738, 735)},
}

// frame decodes the screenshot into the server's frame layout (B, G, R, 0).
func (d desktop) frame(t testing.TB) Frame {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "docs", "screenshots", d.file))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	img, err := png.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	if !d.crop.Empty() {
		img = img.(interface {
			SubImage(image.Rectangle) image.Image
		}).SubImage(d.crop)
	}
	b := img.Bounds()
	pix := make([]byte, 4*b.Dx()*b.Dy())
	for y := range b.Dy() {
		for x := range b.Dx() {
			r, g, bl, _ := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
			o := 4 * (y*b.Dx() + x)
			pix[o], pix[o+1], pix[o+2] = byte(bl>>8), byte(g>>8), byte(r>>8)
		}
	}
	return Frame{W: b.Dx(), H: b.Dy(), Pix: pix}
}

type stillScreen struct{ f Frame }

func (s stillScreen) Capture([]byte) (Frame, error) { return s.f, nil }

// Issue #45: a raw first frame was 1.9 MB and took 30 s through a slow tunnel.
// A compressor that silently stopped compressing (level 0, a stored block per
// band) would still pass every round-trip test, so this one holds the first
// frame of a real desktop to a tenth of raw (it is 1/20 to 1/55 today) and
// checks the pixels survived. It also logs the sizes the docs quote.
func TestFirstFrameOfARealDesktopIsAFractionOfRaw(t *testing.T) {
	for _, d := range desktops {
		fr := d.frame(t)
		_, addr := startServer(t, stillScreen{fr}, nil)
		c := dial(t, addr)
		c.open()
		c.setEncodings(encZlib, encRaw)
		c.request(false, 0, 0, fr.W, fr.H)
		start := time.Now()
		rects := c.update(32)
		total := 0
		for _, r := range rects {
			total += r.zlen
			for row := range r.h {
				o := 4 * ((r.y+row)*fr.W + r.x)
				if !bytes.Equal(r.pix[4*row*r.w:4*(row+1)*r.w], fr.Pix[o:o+4*r.w]) {
					t.Fatalf("%s: row %d of the band at row %d differs from the screenshot", d.name, row, r.y)
				}
			}
		}
		raw := 4 * fr.W * fr.H
		t.Logf("%s: raw %d bytes, zlib %d bytes in %d rectangles (%.1fx smaller); served and inflated in %v", d.name, raw, total, len(rects), float64(raw)/float64(total), time.Since(start).Round(time.Millisecond))
		if total*10 > raw {
			t.Errorf("%s: the first frame is %d bytes of %d raw: not compressed", d.name, total, raw)
		}
	}
}

// BenchmarkFirstFrame is the guest-side CPU of a connection's first frame: a
// new stream, the whole screen, cut into bands and compressed. The two
// screenshots are what the Screen tab usually shows. A frame that does not
// compress is the worst case and the reason for zlibLevel; docs/ has no such
// screenshot, so "photo" (smooth colour fields with sensor grain, which is what
// a video or a picture on the desktop is like) and "noise" stand in for it.
func BenchmarkFirstFrame(b *testing.B) {
	rng := rand.New(rand.NewSource(1))
	photo := Frame{W: 800, H: 600, Pix: make([]byte, 4*800*600)}
	noise := Frame{W: 800, H: 600, Pix: make([]byte, 4*800*600)}
	for y := range 600 {
		for x := range 800 {
			fx, fy := float64(x)/800, float64(y)/600
			base := 128 + 60*math.Sin(6*fx+2*fy) + 40*math.Sin(11*fy-3*fx) + 20*math.Sin(23*fx*fy)
			o := 4 * (y*800 + x)
			for c := range 3 {
				photo.Pix[o+c] = byte(max(0, min(255, base+float64(12*c-12)+rng.NormFloat64()*3)))
				noise.Pix[o+c] = byte(rng.Intn(256))
			}
		}
	}
	for _, f := range []struct {
		name string
		fr   Frame
	}{{"linux", desktops[0].frame(b)}, {"windows", desktops[1].frame(b)}, {"photo", photo}, {"noise", noise}} {
		b.Run(f.name, func(b *testing.B) {
			cl := &clientConn{payload: f.fr.Pix, parts: []wirePart{{rect{0, 0, f.fr.W, f.fr.H}, 0, len(f.fr.Pix)}}}
			b.SetBytes(int64(len(f.fr.Pix)))
			size := 0
			for range b.N {
				cl.zs = zlibStream{} // the first frame of a connection starts its stream
				out, err := cl.zlibMessage(4)
				if err != nil {
					b.Fatal(err)
				}
				size = len(out)
			}
			b.ReportMetric(float64(size), "wire-bytes/frame")
		})
	}
}

// === the wire format against a real server ===

// startX11vnc serves fb (w x h, B, G, R, X) as a raw framebuffer FILE on a
// loopback port, password testPassword; it skips without x11vnc. The file is
// returned so a test can change pixels in place. Same arrangement as
// internal/guestscreen/x11vnc_test.go: no X server, nothing of the analyst's
// own desktop is read.
func startX11vnc(t *testing.T, fb []byte, w, h int) (addr, file string) {
	t.Helper()
	bin, err := exec.LookPath("x11vnc")
	if err != nil {
		t.Skip("no x11vnc on PATH")
	}
	dir := t.TempDir()
	file = filepath.Join(dir, "fb.raw")
	if err := os.WriteFile(file, fb, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "vnc-password"), []byte(testPassword+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "-norc", "-nopw", "-forever", "-shared", "-noxdamage", "-nocursor",
		"-rawfb", "file:"+file+"@"+strconv.Itoa(w)+"x"+strconv.Itoa(h)+"x32",
		"-listen", "127.0.0.1", "-rfbport", strconv.Itoa(port), "-passwdfile", filepath.Join(dir, "vnc-password"))
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir} // no DISPLAY
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		cancel()
		t.Skipf("x11vnc did not start: %v", err)
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	t.Cleanup(func() { cancel(); <-exited })
	addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for up := false; !up; time.Sleep(50 * time.Millisecond) {
		select {
		case <-exited:
			t.Skipf("x11vnc exited before listening (a build without rawfb?): %s", out.String())
		default:
		}
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			up = true
		}
	}
	return addr, file
}

// The format zlib.go writes and the page reads is the one in the spec, which
// does not say where a rectangle's compressed bytes end. Our own server only
// proves we agree with ourselves: a real x11vnc (libvncserver) is the check
// that "one stream, each rectangle flushed to the marker 00 00 ff ff" is what
// the world sends. Its frames go through the same reference inflater as ours:
// the first full frame, then the changed pixels, one stream throughout.
func TestX11vncSendsZlibTheWayTheServerAndPageRead(t *testing.T) {
	fr := desktops[0].frame(t)
	addr, file := startX11vnc(t, fr.Pix, fr.W, fr.H)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	in, err := Open(conn, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if in.W != fr.W || in.H != fr.H {
		t.Fatalf("x11vnc serves %dx%d, want %dx%d", in.W, in.H, fr.W, fr.H)
	}
	c := &tc{t: t, c: conn}
	c.write(append([]byte{msgSetPixelFormat, 0, 0, 0}, NativeFormat.marshal()...)...)
	c.setEncodings(encZlib, encRaw, 1, encDesktopSize) // the page's list

	mirror := make([]byte, len(fr.Pix)) // what a client that applied every rectangle shows
	streamStarted := false
	apply := func(rects []gotRect, label string) {
		for i, r := range rects {
			if r.enc != encZlib {
				t.Fatalf("%s: rectangle %d is encoding %d, want zlib: x11vnc did not take the first of our list", label, i, r.enc)
			}
			if h := r.zdata; !streamStarted {
				streamStarted = true
				// RFC 1950: CM = 8 (deflate) in the low nibble of the first byte, and the two header bytes a multiple of 31.
				if len(h) < 2 || h[0]&0x0f != 8 || binary.BigEndian.Uint16(h)%31 != 0 {
					t.Fatalf("%s: the first rectangle does not begin with a zlib header: % x", label, h[:min(4, len(h))])
				}
			}
			if !bytes.HasSuffix(r.zdata, []byte{0, 0, 0xff, 0xff}) {
				t.Errorf("%s: rectangle %d does not end on the sync-flush marker: ... % x", label, i, r.zdata[max(0, len(r.zdata)-8):])
			}
			for row := range r.h {
				copy(mirror[4*((r.y+row)*fr.W+r.x):], r.pix[4*row*r.w:4*(row+1)*r.w])
			}
		}
	}
	// Updates until the mirror is the screen: x11vnc may split a frame, a
	// client may not assume it comes in one update.
	settle := func(label string) {
		t.Helper()
		for n := 0; !bytes.Equal(mirror, fr.Pix); n++ {
			if n == 20 {
				t.Fatalf("%s: x11vnc never sent what was missing", label)
			}
			c.request(label != "first frame" || n > 0, 0, 0, fr.W, fr.H) // the first request is the only non-incremental one
			apply(c.update(32), label)
		}
	}
	settle("first frame")

	// Change pixels in place (a truncate would let x11vnc read a half-written
	// file) and keep decoding updates until the mirror shows them.
	f, err := os.OpenFile(file, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for y := 100; y < 120; y++ {
		for x := 300; x < 340; x++ {
			o := 4 * (y*fr.W + x)
			fr.Pix[o], fr.Pix[o+1], fr.Pix[o+2] = 0x10, 0x20, 0xf0
		}
		if _, err := f.WriteAt(fr.Pix[4*(y*fr.W+300):4*(y*fr.W+340)], int64(4*(y*fr.W+300))); err != nil {
			t.Fatal(err)
		}
	}
	settle("incremental update")
}
