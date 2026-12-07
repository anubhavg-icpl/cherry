// screen_zlib_test.go: the Screen tab's decoding of the RFB zlib encoding
// (#45) through a real headless Chromium, against VNC servers a test scripts
// byte by byte.
//
// Real: the browser, the page's RFB client with its DecompressionStream, and
// the host's VNC relay (internal/web/vnc.go, the path a libvirt VM takes).
// Scripted: the VNC server, so a test decides exactly what the page is sent,
// hostile or slow included; its zlib encoder is written here, apart from
// internal/rfb's. The page against the agent's own screen server is
// remote_screen_test.go; against real QEMU, qemu_test.go; against a real
// x11vnc, the last test below. Skipped when no Chromium/Chrome is installed.
package e2e

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"image/png"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/anubhavg-icpl/cherry/internal/analysis"
	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/session"
	"github.com/anubhavg-icpl/cherry/internal/vm"
	"github.com/anubhavg-icpl/cherry/internal/web"
)

// === scripted servers: what the wire carries ===

// rfbRect is a rectangle header (x, y, w, h, encoding) followed by body.
func rfbRect(x, y, w, h int, enc int32, body []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(x))
	b = binary.BigEndian.AppendUint16(b, uint16(y))
	b = binary.BigEndian.AppendUint16(b, uint16(w))
	b = binary.BigEndian.AppendUint16(b, uint16(h))
	b = binary.BigEndian.AppendUint32(b, uint32(enc))
	return append(b, body...)
}

// zlibRect is a zlib-encoded rectangle: encoding 6, the length of data, data.
func zlibRect(x, y, w, h int, data []byte) []byte {
	return rfbRect(x, y, w, h, 6, append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...))
}

// updateOf is a FramebufferUpdate message of the given rectangles.
func updateOf(rects ...[]byte) []byte {
	b := binary.BigEndian.AppendUint16([]byte{0, 0}, uint16(len(rects)))
	for _, r := range rects {
		b = append(b, r...)
	}
	return b
}

// zserver is one connection's zlib stream as a server writes it: one writer,
// never reset, flushed at the end of every rectangle.
type zserver struct {
	buf bytes.Buffer
	w   *zlib.Writer
}

// data is the zlibData of the next rectangle, whose pixels are raw.
func (z *zserver) data(raw []byte) []byte {
	if z.w == nil {
		z.w = zlib.NewWriter(&z.buf)
	}
	z.buf.Reset()
	z.w.Write(raw)
	z.w.Flush()
	return bytes.Clone(z.buf.Bytes())
}

// gradient is the frame the tests draw: pixel (x, y) is B = 3x, G = 5y, R = x+y
// (mod 256), X = 0, in the pixel format the page asks for. Every byte differs
// from its neighbours, so an inflater that drops, repeats or shifts one is seen.
func gradient(w, h int) []byte {
	pix := make([]byte, 4*w*h)
	for y := range h {
		for x := range w {
			o := 4 * (y*w + x)
			pix[o], pix[o+1], pix[o+2] = byte(3*x), byte(5*y), byte(x+y)
		}
	}
	return pix
}

// canvasIsGradient is a JS expression that is "ok" when the Screen canvas
// shows gradient(w, h) in full, and otherwise names the first wrong pixel.
func canvasIsGradient(w, h int) string {
	return fmt.Sprintf(`(() => { const c = document.getElementById("vnc");
		if (c.width !== %[1]d || c.height !== %[2]d) return "the canvas is " + c.width + "x" + c.height;
		const d = c.getContext("2d").getImageData(0, 0, %[1]d, %[2]d).data;
		for (let y = 0; y < %[2]d; y++) for (let x = 0; x < %[1]d; x++) {
			const o = 4 * (y * %[1]d + x), want = [(x + y) & 255, (5 * y) & 255, (3 * x) & 255, 255];
			for (let k = 0; k < 4; k++) if (d[o + k] !== want[k]) return "pixel " + x + "," + y + " is " + Array.from(d.slice(o, o + 4)) + ", want " + want;
		}
		return "ok"; })()`, w, h)
}

// === the page ===

const (
	statusJS = `document.getElementById("vnc-status").textContent`
	whyJS    = `document.getElementById("vnc-why").textContent`
	statsJS  = `JSON.stringify(vnc.stats)`
)

// screenPage is a headless Chromium on the analyst UI whose Screen tab shows
// the VNC display at vncAddr.
type screenPage struct {
	t   *testing.T
	ctx context.Context
}

func newScreenPage(t *testing.T, vncAddr string) *screenPage {
	t.Helper()
	browser := findBrowser()
	if browser == "" {
		t.Skip("no Chromium/Chrome on PATH; the browser-driven e2e needs one")
	}
	repo, _ := filepath.Abs("../..")
	cfg := config.Config{Root: t.TempDir()}
	os.MkdirAll(cfg.SessionsDir(), 0o755)
	enr, err := analysis.NewEnricher(filepath.Join(repo, "db", "GeoLite2-Country.mmdb"),
		filepath.Join(repo, "db", "countries.json"), filepath.Join(repo, "db", "msft-public-ips.csv"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { enr.Close() })
	ui := web.New(web.Deps{Cfg: cfg, Store: session.NewStore(cfg.SessionsDir()), VM: &pngVM{}, Builder: enr,
		InstallCommand: vm.InstallCommand, Logf: t.Logf, VNCAddr: vncAddr})
	t.Cleanup(ui.Close)
	srv := httptest.NewServer(ui)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	actx, acancel := chromedp.NewExecAllocator(ctx, browserOpts(t, browser)...)
	t.Cleanup(acancel)
	bctx, bcancel := chromedp.NewContext(actx, chromedp.WithLogf(t.Logf))
	t.Cleanup(bcancel)
	if err := chromedp.Do(bctx, chromedp.EmulateViewport(1280, 900), chromedp.Navigate(srv.URL), chromedp.WaitVisible(chromedp.ID("b-run"))); err != nil {
		t.Fatal(err)
	}
	return &screenPage{t, bctx}
}

// str evaluates a JS expression to a string.
func (p *screenPage) str(js string) string {
	p.t.Helper()
	s, err := chromedp.Run(p.ctx, chromedp.Evaluate[string](js))
	if err != nil {
		p.t.Fatalf("evaluating %.60q: %v", js, err)
	}
	return s
}

func (p *screenPage) run(js string) {
	p.t.Helper()
	if err := chromedp.Do(p.ctx, chromedp.Evaluate[chromedp.Void](js)); err != nil {
		p.t.Fatalf("running %.60q: %v", js, err)
	}
}

// wait polls until the JS predicate is true, and fails with what the tab said.
func (p *screenPage) wait(what, cond string) {
	p.t.Helper()
	err := chromedp.Do(p.ctx, chromedp.Poll[chromedp.Void](cond, chromedp.WithPollingInterval(50*time.Millisecond), chromedp.WithPollingTimeout(30*time.Second)))
	if err != nil {
		p.t.Fatalf("waiting for %s: %v (status %q, why %q, stats %s)", what, err, p.str(statusJS), p.str(whyJS), p.str(statsJS))
	}
}

// openScreen selects the Screen tab, which connects.
func (p *screenPage) openScreen() {
	p.t.Helper()
	if err := chromedp.Do(p.ctx, chromedp.Click(chromedp.CSS(`[data-tab="screen"]`))); err != nil {
		p.t.Fatal(err)
	}
}

// reconnect clicks Connect once the previous connection has gone.
func (p *screenPage) reconnect() {
	p.t.Helper()
	p.wait("the connection to end", `document.getElementById("vnc-connect").textContent === "Connect"`)
	if err := chromedp.Do(p.ctx, chromedp.Click(chromedp.ID("vnc-connect"))); err != nil {
		p.t.Fatal(err)
	}
}

// === tests ===

// Where the server answers Raw to everything (QEMU does when zlib is not
// offered; a minimal server always does), or the browser cannot inflate at all,
// the Screen tab must still show the desktop: zlib is an offer, never a
// requirement. The second case also proves the page asks the browser rather
// than assuming it.
func TestScreenTabKeepsWorkingWhereZlibIsNotAvailable(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup string // JS run before the page connects
		offer []int32
	}{
		{"the server answers Raw although zlib was offered first", "", []int32{6, 0, 1, -223}},
		{"the browser has no DecompressionStream, so Raw is all the page offers", "window.DecompressionStream = undefined", []int32{0, 1, -223}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			offered := make(chan []int32, 1)
			addr, _ := fakeRFBWith(t, 64, 48, func(c net.Conn, w, h int, offer []int32) {
				offered <- slices.Clone(offer)
				redWithGreenPixel(c, w, h, offer)
			})
			p := newScreenPage(t, addr)
			if tt.setup != "" {
				p.run(tt.setup)
			}
			p.openScreen()
			p.wait("the first frame", statusJS+` === "Connected: cherry-test"`)
			p.wait("the server's red and green pixels", `(() => { const d = document.getElementById("vnc").getContext("2d").getImageData(0, 0, 2, 1).data;
				return d[0] === 255 && d[1] === 0 && d[4] === 0 && d[5] === 255; })()`)
			if got := <-offered; !slices.Equal(got, tt.offer) {
				t.Errorf("the page offered encodings %v, want %v, most preferred first", got, tt.offer)
			}
			if stats := p.str(statsJS); stats != `{"raw":1,"zlib":0,"copy":0}` {
				t.Errorf("rectangles painted %s, want the one Raw rectangle the server sent", stats)
			}
		})
	}
}

// The server of a cloud guest runs next to malware: whatever a zlib rectangle
// carries, the page must refuse it by name and show nothing from it, not hang,
// paint garbage, or inflate without a bound. Each case is one way a hostile or
// broken server can lie.
func TestPageRefusesHostileZlibRectanglesAndSaysSo(t *testing.T) {
	const w, h = 16, 16 // the rectangle every case claims: 16*16*4 = 1024 pixel bytes
	// A valid stream of a million zero bytes is about 2 KB (Go's deflate, 500:1
	// here): under the page's bound on the length of the data for this
	// rectangle, so that only the bound on its output can stop it, and nearly a
	// thousand times the pixels the rectangle has.
	bomb := (&zserver{}).data(make([]byte, 1_000_000))
	if len(bomb) > w*h*4+w*h+1024 {
		t.Fatalf("test premise: the bomb is %d bytes on the wire, the page's length bound would stop it before it is inflated", len(bomb))
	}
	for _, tt := range []struct {
		name   string
		update []byte
		why    string // what the tab must tell the analyst
		not    string // what it must not blame instead
	}{
		{"a million bytes of pixels in a 16x16 rectangle", updateOf(zlibRect(0, 0, w, h, bomb)), "longer than the rectangle they belong to", ""},
		{"a length that no 4x4 rectangle can need", updateOf(rfbRect(0, 0, 4, 4, 6, binary.BigEndian.AppendUint32(nil, 0x7fffffff))), "2147483647 bytes of compressed pixels for a 4x4 rectangle", ""},
		// The browser words its own complaint about the bytes (Chromium and
		// Firefox differ), so this case says what the cause is not: bytes that
		// are not zlib are refused when the inflater reports them, never waited
		// on for two seconds as a stream that ended early.
		{"bytes that are not zlib", updateOf(zlibRect(0, 0, w, h, bytes.Repeat([]byte{0xaa, 0x55}, 50))), "bad compressed pixels", "they end before the rectangle does"},
		{"pixels that stop before the rectangle does", updateOf(zlibRect(0, 0, w, h, (&zserver{}).data(make([]byte, 100)))), "they end before the rectangle does", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			addr, _ := fakeRFBWith(t, 64, 48, func(c net.Conn, _, _ int, _ []int32) { c.Write(tt.update) })
			p := newScreenPage(t, addr)
			p.openScreen()
			p.wait("the tab to refuse the rectangle", statusJS+` === "Not connected."`)
			why := p.str(whyJS)
			t.Logf("the tab says %q", why)
			if !strings.Contains(why, tt.why) {
				t.Errorf("the tab says %q, want it to say %q", why, tt.why)
			}
			if tt.not != "" && strings.Contains(why, tt.not) {
				t.Errorf("the tab says %q: it blames %q, which is not the cause", why, tt.not)
			}
			if hidden := p.str(`String(document.getElementById("vnc").hidden)`); hidden != "true" {
				t.Error("the canvas is still shown beside the refusal")
			}
		})
	}
}

// Issue #45: through a slow tunnel the first frame took 30 s of a black
// canvas and a status that said "Connected". The tab now says that the frame
// is awaited from the moment the handshake is done, how much of it has
// arrived, and paints each band of it as it lands; only when it is all there
// does it say "Connected".
func TestPageShowsTheFirstFrameArrivingOnASlowLink(t *testing.T) {
	const w, h = 128, 96 // three bands of 32 rows, 16 KB of pixels each
	start, release := make(chan struct{}), make(chan struct{})
	addr, _ := fakeRFBWith(t, w, h, func(c net.Conn, _, _ int, _ []int32) {
		pix, z := gradient(w, h), &zserver{}
		band := func(i int) []byte {
			return zlibRect(0, 32*i, w, 32, z.data(pix[4*w*32*i:4*w*32*(i+1)]))
		}
		<-start
		c.Write(append([]byte{0, 0, 0, 3}, band(0)...)) // the update header and the first band, and then the link stalls
		<-release
		c.Write(append(band(1), band(2)...))
	})
	p := newScreenPage(t, addr)
	p.openScreen()
	// The handshake is done and not a byte of the frame has come: the canvas is black, and the tab says why.
	p.wait("the tab to say the first frame is awaited", statusJS+` === "Receiving the first frame…"`)
	close(start)
	p.wait("a count of what has arrived", `/^Receiving the first frame… [1-9][0-9]* KB$/.test(`+statusJS+`)`)
	t.Logf("status while the first frame is in flight: %q", p.str(statusJS))
	if top := p.str(`String(document.getElementById("vnc").getContext("2d").getImageData(3, 3, 1, 1).data[3])`); top != "255" {
		t.Error("the first band has arrived but is not painted: nothing shows until the whole frame is in")
	}
	if bottom := p.str(`String(document.getElementById("vnc").getContext("2d").getImageData(3, 80, 1, 1).data[3])`); bottom != "0" {
		t.Error("the last band is painted before it was sent")
	}
	close(release)
	p.wait("the first frame to complete", statusJS+` === "Connected: cherry-test"`)
	p.wait("the whole gradient", canvasIsGradient(w, h)+` === "ok"`)
}

// === a real x11vnc ===

// startX11vnc serves a raw 32-bit framebuffer file (B, G, R, X) as a VNC
// display with no password on a loopback port, the way a Linux desktop image
// does for the Screen tab; it skips without x11vnc. No X server and nothing of
// the analyst's own desktop is involved: -rawfb reads the file.
func startX11vnc(t *testing.T, fb []byte, w, h int) (addr string) {
	t.Helper()
	bin, err := exec.LookPath("x11vnc")
	if err != nil {
		t.Skip("no x11vnc on PATH")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "fb.raw")
	if err := os.WriteFile(file, fb, 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 85*time.Second)
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "-norc", "-nopw", "-forever", "-shared", "-noxdamage", "-nocursor",
		"-rawfb", "file:"+file+"@"+strconv.Itoa(w)+"x"+strconv.Itoa(h)+"x32",
		"-listen", "127.0.0.1", "-rfbport", strconv.Itoa(port))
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
	return addr
}

// The page reads zlib as the world writes it, not just as this repo's
// encoders do: a real x11vnc (libvncserver, what the Linux desktop images
// run) takes the first encoding the page lists, sends the Linux guest's
// screenshot as 800x40 bands on one stream, and every pixel must reach the
// canvas. The checksum is over the whole 800x600 canvas.
func TestScreenTabReadsARealX11vncsZlibRectangles(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "docs", "screenshots", "screen-linux.png"))
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	fb, rgba := make([]byte, 4*w*h), make([]byte, 4*w*h)
	for y := range h {
		for x := range w {
			r, g, bl, _ := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
			o := 4 * (y*w + x)
			fb[o], fb[o+1], fb[o+2] = byte(bl>>8), byte(g>>8), byte(r>>8)
			rgba[o], rgba[o+1], rgba[o+2], rgba[o+3] = byte(r>>8), byte(g>>8), byte(bl>>8), 255
		}
	}
	sum := fnv.New32a()
	sum.Write(rgba)
	addr := startX11vnc(t, fb, w, h)

	p := newScreenPage(t, addr)
	p.openScreen()
	p.wait("the first frame", `(`+statusJS+`).startsWith("Connected: ")`)
	p.wait("the screenshot's pixels on the canvas", fmt.Sprintf(`(() => { const c = document.getElementById("vnc");
		const d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
		let h = 2166136261; for (let i = 0; i < d.length; i++) h = Math.imul(h ^ d[i], 16777619) >>> 0;
		return c.width === %d && c.height === %d && h === %d; })()`, w, h, sum.Sum32()))
	var stats struct{ Raw, Zlib, Copy int }
	if err := json.Unmarshal([]byte(p.str(statsJS)), &stats); err != nil {
		t.Fatal(err)
	}
	t.Logf("x11vnc's first frame reached the page as %d zlib and %d Raw rectangles", stats.Zlib, stats.Raw)
	if stats.Zlib == 0 || stats.Raw != 0 {
		t.Errorf("rectangles painted: %+v, want zlib only: x11vnc did not take the first encoding the page offered", stats)
	}
}
