// remote_screen_test.go: the Screen tab and replay screenshots of a remote
// ("cloud") guest (#40, #44) through a real headless Chromium.
//
// Real: the browser and the page's RFB client, the host's Screen relay
// (internal/web/screen.go), the guest-screen dialer (internal/guestscreen), the
// guest API with its one-guest-per-session binding, the agent's session loop
// with its screen supervision (internal/agent/screen.go), and the screen
// server itself (the helper's password handshake and RFB server, run
// in-process by agent.InProcessScreen).
// Not real, because CI has neither: the Windows capture and injection (a
// fake desktop answers), and the guest's network (everything is loopback;
// the dialer's address seam checks that only the session's bound guest on
// the screen port is ever dialled).
//
// The page offers zlib first, so the frames between the real screen server and
// the real page travel as zlib rectangles on one stream (#45): the test checks
// that the page negotiated it, drew every pixel of the first frame, and then
// drew a change that arrived as a second rectangle on the same stream.
// screen_zlib_test.go has the page against scripted and hostile servers.
//
// Skipped when no Chromium/Chrome is installed. CHERRY_E2E_ARTIFACTS=<dir>
// keeps a screenshot of the tab: with no screen to show, and with one.
package e2e

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/anubhavg-icpl/cherry/internal/agent"
	"github.com/anubhavg-icpl/cherry/internal/ai"
	"github.com/anubhavg-icpl/cherry/internal/analysis"
	"github.com/anubhavg-icpl/cherry/internal/capture"
	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/guestapi"
	"github.com/anubhavg-icpl/cherry/internal/guestscreen"
	"github.com/anubhavg-icpl/cherry/internal/rfb"
	"github.com/anubhavg-icpl/cherry/internal/session"
	"github.com/anubhavg-icpl/cherry/internal/vm"
	"github.com/anubhavg-icpl/cherry/internal/web"
)

// fakeDesktop is the guest's display and input: a 64x48 desktop whose top row
// is red except pixel (1,0), which is green, and whose other rows are the
// gradient of gradient() (every byte different, so the zlib stream carries
// something a decoder can get wrong), plus a log of what was injected.
// mark() paints pixel (10,10) blue: a change after the first frame.
type fakeDesktop struct {
	mu     sync.Mutex
	events []string
	marked atomic.Bool
}

func (d *fakeDesktop) mark() { d.marked.Store(true) }

func (d *fakeDesktop) Capture([]byte) (rfb.Frame, error) {
	const w, h = 64, 48
	pix := gradient(w, h)
	for x := 0; x < w; x++ {
		o := 4 * x
		pix[o], pix[o+1], pix[o+2] = 0, 0, 255 // B, G, R, X: red
	}
	pix[4], pix[5], pix[6] = 0, 255, 0
	if d.marked.Load() {
		o := 4 * (10*w + 10)
		pix[o], pix[o+1], pix[o+2] = 255, 0, 0
	}
	return rfb.Frame{W: w, H: h, Pix: pix}, nil
}

// deskIs is a JS expression that is "ok" when the Screen canvas shows
// fakeDesktop's frame, with the blue mark or without it, and otherwise names
// the first wrong pixel.
func deskIs(marked bool) string {
	return fmt.Sprintf(`(() => { const c = document.getElementById("vnc");
		if (c.width !== 64 || c.height !== 48) return "the canvas is " + c.width + "x" + c.height;
		const d = c.getContext("2d").getImageData(0, 0, 64, 48).data;
		for (let y = 0; y < 48; y++) for (let x = 0; x < 64; x++) {
			let want = y === 0 ? (x === 1 ? [0, 255, 0] : [255, 0, 0]) : [(x + y) & 255, (5 * y) & 255, (3 * x) & 255];
			if (%t && x === 10 && y === 10) want = [0, 0, 255];
			const o = 4 * (y * 64 + x);
			if (d[o] !== want[0] || d[o + 1] !== want[1] || d[o + 2] !== want[2] || d[o + 3] !== 255) return "pixel " + x + "," + y + " is " + Array.from(d.slice(o, o + 4)) + ", want " + want;
		}
		return "ok"; })()`, marked)
}

func (d *fakeDesktop) Pointer(x, y int, b uint8) {
	d.mu.Lock()
	d.events = append(d.events, fmt.Sprintf("ptr %d %d %d", b, x, y))
	d.mu.Unlock()
}

func (d *fakeDesktop) Key(sym uint32, down bool) {
	v := 0
	if down {
		v = 1
	}
	d.mu.Lock()
	d.events = append(d.events, fmt.Sprintf("key %d %x", v, sym))
	d.mu.Unlock()
}

func (d *fakeDesktop) saw(ev string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, e := range d.events {
		if e == ev {
			return true
		}
	}
	return false
}

func (d *fakeDesktop) sawPointerNear(mask uint8, x, y, slack int) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, e := range d.events {
		var m, px, py int
		if n, _ := fmt.Sscanf(e, "ptr %d %d %d", &m, &px, &py); n == 3 && m == int(mask) &&
			px >= x-slack && px <= x+slack && py >= y-slack && py <= y+slack {
			return true
		}
	}
	return false
}

// remoteVM is remote mode's VM seam as cmd/cherry wires it: no lifecycle
// (the guest is managed elsewhere) and screenshots from the guest's own
// screen server.
type remoteVM struct {
	*pngVM
	screen *guestscreen.Dialer
}

func (r *remoteVM) Screenshot(string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return r.screen.GrabPNG(ctx)
}

func TestRemoteGuestScreenTabAndReplayScreenshots(t *testing.T) {
	browser := findBrowser()
	if browser == "" {
		t.Skip("no Chromium/Chrome on PATH; the browser-driven e2e needs one")
	}
	repo, _ := filepath.Abs("../..")
	root := t.TempDir()
	cfg := config.Config{Root: root}
	os.MkdirAll(cfg.SessionsDir(), 0o755)
	os.MkdirAll(filepath.Dir(cfg.AgentExe()), 0o755)
	os.WriteFile(cfg.AgentExe(), []byte("MZagent"), 0o644)
	artifacts := os.Getenv("CHERRY_E2E_ARTIFACTS")

	// ---- the host, wired like cmd/cherry in remote mode ----
	store := session.NewStore(cfg.SessionsDir())
	ca, err := capture.LoadOrCreateCA(cfg.CADir())
	if err != nil {
		t.Fatal(err)
	}
	enr, err := analysis.NewEnricher(filepath.Join(repo, "db", "GeoLite2-Country.mmdb"),
		filepath.Join(repo, "db", "countries.json"), filepath.Join(repo, "db", "msft-public-ips.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer enr.Close()

	desk := &fakeDesktop{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bind := ln.Addr().String() // where the guest's screen server really listens
	ln.Close()
	var dialMu sync.Mutex
	var dialed []string
	dialer := &guestscreen.Dialer{
		Store: store,
		Nets:  func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("127.0.0.2/8")} }, // the host is .2, the guest .1
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			dialMu.Lock()
			dialed = append(dialed, addr)
			dialMu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, "tcp", bind)
		},
	}
	fvm := &remoteVM{pngVM: &pngVM{}, screen: dialer}
	ui := web.New(web.Deps{Cfg: cfg, Store: store, VM: fvm, Builder: enr, AI: ai.New("http://127.0.0.1:1/v1", "m"),
		InstallCommand: vm.InstallCommand, Logf: t.Logf, Screen: dialer})
	defer ui.Close()
	uiSrv := httptest.NewServer(ui)
	defer uiSrv.Close()
	guestSrv := httptest.NewServer((&guestapi.Server{Store: store, AgentExe: cfg.AgentExe(),
		SampleZip: cfg.CurrentZip(), RunURL: cfg.CurrentURL(), CACert: ca.CertDER(), InstallCommand: vm.InstallCommand}).Handler())
	defer guestSrv.Close()

	// ---- a run is started, but no guest has come yet ----
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	mw.WriteField("os", "win10")
	fw, _ := mw.CreateFormFile("sample", "sample.zip")
	fw.Write([]byte("PK\x03\x04sample"))
	mw.Close()
	var run struct{ Session string }
	decode(t, must(http.Post(uiSrv.URL+"/api/run", mw.FormDataContentType(), &mp)), &run)

	// ---- the analyst's browser ----
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	actx, acancel := chromedp.NewExecAllocator(ctx, browserOpts(t, browser)...)
	defer acancel()
	bctx, bcancel := chromedp.NewContext(actx, chromedp.WithLogf(t.Logf))
	defer bcancel()
	waitJS := func(js string) chromedp.Action[chromedp.Void] {
		return chromedp.Poll[chromedp.Void](js, chromedp.WithPollingInterval(100*time.Millisecond), chromedp.WithPollingTimeout(30*time.Second))
	}
	shot := func(name string) {
		if artifacts == "" {
			return
		}
		buf, err := chromedp.Run(bctx, chromedp.FullScreenshot(90))
		if err != nil {
			t.Logf("screenshot %s: %v", name, err)
			return
		}
		os.MkdirAll(artifacts, 0o755)
		os.WriteFile(filepath.Join(artifacts, name+".png"), buf, 0o644)
	}
	text := func(id string) string {
		s, err := chromedp.Run(bctx, chromedp.Text(chromedp.ID(id)))
		if err != nil {
			t.Fatalf("read #%s: %v", id, err)
		}
		return s
	}

	// #40: with no guest the tab says why, and shows no empty canvas.
	if err := chromedp.Do(bctx, chromedp.EmulateViewport(1280, 900), chromedp.Navigate(uiSrv.URL),
		chromedp.WaitVisible(chromedp.ID("b-run")),
		chromedp.Click(chromedp.CSS(`[data-tab="screen"]`)),
		waitJS(`!document.getElementById("vnc-why").hidden && document.getElementById("vnc-why").textContent.includes("no guest yet")`),
	); err != nil {
		t.Fatalf("Screen tab with no guest: %v (status %q, why %q)", err, text("vnc-status"), text("vnc-why"))
	}
	if hidden, _ := chromedp.Run(bctx, chromedp.Evaluate[bool](`document.getElementById("vnc").hidden`)); !hidden {
		t.Error("an empty canvas stands in for the explanation")
	}
	shot("remote-screen-1-no-guest")

	// ---- the guest comes up: the real agent loop, the real screen server ----
	win := &winFake{}
	a, err := agent.New(agent.Config{BaseURL: guestSrv.URL, Dest: filepath.Join(t.TempDir(), "d"),
		Sources: agent.Sources{Procs: win, Net: win, Reg: win}, Logf: t.Logf,
		Screen:   agent.InProcessScreen(func() (rfb.FrameSource, rfb.InputSink, error) { return desk, desk, nil }, bind),
		PollIdle: 100 * time.Millisecond, PollActive: 200 * time.Millisecond, TreeEvery: time.Hour, SniffEvery: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	agentDone := make(chan struct{})
	go func() { a.Run(ctx); close(agentDone) }()
	defer func() { cancel(); <-agentDone }()
	waitFor(t, 20*time.Second, "the guest to report its screen password", func() bool { _, ok := store.Screen(); return ok })

	// The page connects again (the Connect button), now to a real screen.
	if err := chromedp.Do(bctx, chromedp.Click(chromedp.ID("vnc-connect")),
		waitJS(`document.getElementById("vnc-status").textContent.startsWith("Connected: ") && document.getElementById("vnc-why").hidden && !document.getElementById("vnc").hidden`),
		waitJS(deskIs(false)+` === "ok"`),
	); err != nil {
		t.Fatalf("Screen tab with a guest: %v (status %q, why %q)", err, text("vnc-status"), text("vnc-why"))
	}
	shot("remote-screen-2-connected")

	// #45: the page offered zlib first and the guest's screen server took it, so
	// every rectangle that drew the desktop above was zlib. A change after the
	// first frame then arrives as a second rectangle on the same zlib stream:
	// a stream that restarted, or a page that did not keep its inflater across
	// rectangles, fails here and not on the first frame.
	zlibOnly := `vnc.zok === true && vnc.stats.zlib > 0 && vnc.stats.raw === 0`
	if ok, _ := chromedp.Run(bctx, chromedp.Evaluate[bool](zlibOnly)); !ok {
		stats, _ := chromedp.Run(bctx, chromedp.Evaluate[string](`vnc.zok + " " + JSON.stringify(vnc.stats)`))
		t.Errorf("the page offered zlib and painted: %s; want zlib offered and only zlib rectangles", stats)
	}
	desk.mark()
	if err := chromedp.Do(bctx, waitJS(deskIs(true)+` === "ok"`), waitJS(`vnc.stats.zlib >= 2 && vnc.stats.raw === 0`)); err != nil {
		stats, _ := chromedp.Run(bctx, chromedp.Evaluate[string](`JSON.stringify(vnc.stats)`))
		t.Fatalf("a change after the first frame did not reach the canvas: %v (stats %s)", err, stats)
	}
	pw := ""
	if sc, ok := store.Screen(); ok {
		pw = sc.Password.Reveal()
	}
	if pw == "" {
		t.Fatal("no screen password in the store")
	}
	if html, _ := chromedp.Run(bctx, chromedp.Evaluate[string](`document.documentElement.outerHTML`)); strings.Contains(html, pw) {
		t.Fatal("the guest's screen password is in the analyst's page")
	}

	// Input from the page reaches the guest's desktop through both hops.
	if err := chromedp.Do(bctx, chromedp.Click(chromedp.ID("vnc")), chromedp.SendKeys(chromedp.ID("vnc"), "a\r")); err != nil {
		t.Fatalf("input: %v", err)
	}
	waitFor(t, 15*time.Second, "the click and the keys to reach the guest", func() bool {
		return desk.sawPointerNear(1, 32, 24, 8) && desk.saw("key 1 61") && desk.saw("key 0 61") && desk.saw("key 1 ff0d")
	})

	// #40: replay screenshots exist for a remote guest: PNGs of the guest's own desktop.
	shotsDir := cfg.ScreenshotsDir(run.Session)
	waitFor(t, 20*time.Second, "a replay screenshot of the guest", func() bool {
		m, _ := filepath.Glob(filepath.Join(shotsDir, "*.png"))
		return len(m) > 0
	})
	m, _ := filepath.Glob(filepath.Join(shotsDir, "*.png"))
	b, err := os.ReadFile(m[0])
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("replay screenshot is not a PNG: %v", err)
	}
	if r, g, bl, _ := img.At(0, 0).RGBA(); img.Bounds().Dx() != 64 || img.Bounds().Dy() != 48 || r>>8 != 255 || g != 0 || bl != 0 {
		t.Fatalf("replay screenshot %v, pixel (0,0) %d %d %d: not the guest's desktop", img.Bounds(), r>>8, g, bl)
	}

	// The SSRF boundary, end to end: every connection the host made went to
	// the one guest bound to the session, on the screen port, and nowhere else.
	dialMu.Lock()
	defer dialMu.Unlock()
	if len(dialed) == 0 {
		t.Fatal("the host never dialled the guest")
	}
	for _, addr := range dialed {
		if want := net.JoinHostPort("127.0.0.1", fmt.Sprint(config.ScreenPort)); addr != want {
			t.Errorf("the host dialled %q, want only %q", addr, want)
		}
	}
}
