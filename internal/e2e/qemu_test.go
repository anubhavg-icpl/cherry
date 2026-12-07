// qemu_test.go: the Screen tab (#15) against a REAL QEMU VNC server, the
// same server libvirt starts for a Cherry VM. The fake RFB server in
// browser_test.go only proves the page speaks the protocol as written; this
// proves it speaks QEMU's: version and security negotiation, the pixel
// format and encodings QEMU actually sends, and key events QEMU accepts.
//
// The VM has no disk: SeaBIOS waits at "Press ESC for boot menu", and an Esc
// typed into the page must bring up the boot menu, changing the screen.
// Skipped without qemu-system-x86_64, a usable /dev/kvm, or Chromium (CI).
package e2e

import (
	"context"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"

	"github.com/anubhavg-icpl/cherry/internal/analysis"
	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/session"
	"github.com/anubhavg-icpl/cherry/internal/vm"
	"github.com/anubhavg-icpl/cherry/internal/web"
)

func TestScreenTabDrivesARealQEMU(t *testing.T) {
	qemu, err := exec.LookPath("qemu-system-x86_64")
	if err != nil {
		t.Skip("no qemu-system-x86_64")
	}
	if f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err != nil {
		t.Skipf("no usable /dev/kvm: %v", err)
	} else {
		f.Close()
	}
	browser := findBrowser()
	if browser == "" {
		t.Skip("no Chromium/Chrome")
	}

	// A free loopback port above 5900 for QEMU's "-vnc 127.0.0.1:<display>".
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	q := exec.CommandContext(ctx, qemu, "-machine", "q35,accel=kvm", "-m", "128", "-nodefaults", "-vga", "std",
		"-display", "none", "-name", "cherry-e2e", "-vnc", "127.0.0.1:"+strconv.Itoa(port-5900),
		"-boot", "menu=on,splash-time=60000", "-no-reboot")
	q.Stderr = os.Stderr
	if err := q.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { q.Process.Kill(); q.Wait() }()
	vncAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	waitFor(t, 10*time.Second, "QEMU's VNC port", func() bool {
		c, err := net.Dial("tcp", vncAddr)
		if err == nil {
			c.Close()
		}
		return err == nil
	})

	repo, _ := filepath.Abs("../..")
	cfg := config.Config{Root: t.TempDir()}
	os.MkdirAll(cfg.SessionsDir(), 0o755)
	enr, err := analysis.NewEnricher(filepath.Join(repo, "db", "GeoLite2-Country.mmdb"),
		filepath.Join(repo, "db", "countries.json"), filepath.Join(repo, "db", "msft-public-ips.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer enr.Close()
	ui := web.New(web.Deps{Cfg: cfg, Store: session.NewStore(cfg.SessionsDir()), VM: &pngVM{}, Builder: enr,
		InstallCommand: vm.InstallCommand, Logf: t.Logf, VNCAddr: vncAddr})
	defer ui.Close()
	srv := httptest.NewServer(ui)
	defer srv.Close()

	actx, acancel := chromedp.NewExecAllocator(ctx, browserOpts(t, browser)...)
	defer acancel()
	bctx, bcancel := chromedp.NewContext(actx, chromedp.WithLogf(t.Logf))
	defer bcancel()
	poll := func(js string) chromedp.Action[chromedp.Void] {
		return chromedp.Poll[chromedp.Void](js, chromedp.WithPollingInterval(200*time.Millisecond), chromedp.WithPollingTimeout(30*time.Second))
	}
	// lit counts non-black pixels in the band where SeaBIOS prints "Select
	// boot device:" (text row 4, y 60..90 at 16 px per row): blank at the
	// prompt, drawn once Esc reaches the guest. A whole-screen hash is not
	// enough: QEMU's later updates change it with nothing visible.
	lit := func() int {
		n, err := chromedp.Run(bctx, chromedp.Evaluate[int](`(() => { const d = document.getElementById("vnc").getContext("2d").getImageData(0, 60, 300, 30).data;
			let n = 0; for (let i = 0; i < d.length; i += 4) if (d[i] + d[i+1] + d[i+2] > 200) n++; return n; })()`))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	status := func() string {
		s, _ := chromedp.Run(bctx, chromedp.Text(chromedp.ID("vnc-status")))
		return s
	}
	shot := func(name string) {
		dir := os.Getenv("CHERRY_E2E_ARTIFACTS")
		if dir == "" {
			return
		}
		buf, err := chromedp.Run(bctx, chromedp.Screenshot(chromedp.ID("vnc")))
		if err == nil {
			os.MkdirAll(dir, 0o755)
			os.WriteFile(filepath.Join(dir, name+".png"), buf, 0o644)
		}
	}

	// QEMU's ServerInit names the VM; the BIOS screen is drawn (not black).
	if err := chromedp.Do(bctx, chromedp.Navigate(srv.URL), chromedp.Click(chromedp.CSS(`[data-tab="screen"]`)),
		poll(`document.getElementById("vnc-status").textContent === "Connected: QEMU (cherry-e2e)"`),
		poll(`(() => { const c = document.getElementById("vnc"), d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
			for (let i = 0; i < d.length; i += 4) if (d[i] || d[i+1] || d[i+2]) return true; return false; })()`),
	); err != nil {
		t.Fatalf("connect to QEMU: %v (status %q)", err, status())
	}
	// Wait until SeaBIOS shows its prompt (and nothing in the menu band).
	waitFor(t, 20*time.Second, "the BIOS prompt", func() bool { return lit() == 0 })
	time.Sleep(time.Second)
	shot("qemu-1-bios")
	if err := chromedp.Do(bctx, chromedp.Click(chromedp.ID("vnc")),
		chromedp.KeyEvent(kb.Escape),
	); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 15*time.Second, "the boot menu after Esc", func() bool { return lit() > 50 })
	shot("qemu-2-boot-menu")
	if s := status(); s != "Connected: QEMU (cherry-e2e)" {
		t.Fatalf("connection lost: %q", s)
	}
	// #45: the page lists zlib first and QEMU takes the first encoding it
	// supports, so what drew the BIOS and the boot menu above was QEMU's own
	// zlib encoder (ui/vnc-enc-zlib.c, whole-screen rectangles on one stream
	// per connection), not an encoder written for this repo's tests.
	stats, _ := chromedp.Run(bctx, chromedp.Evaluate[string](`JSON.stringify(vnc.stats)`))
	t.Logf("rectangles QEMU sent the page: %s", stats)
	if zok, _ := chromedp.Run(bctx, chromedp.Evaluate[bool](`vnc.zok && vnc.stats.zlib > 0`)); !zok {
		t.Errorf("the page painted %s: QEMU did not answer in zlib, which the page offered first", stats)
	}
}
