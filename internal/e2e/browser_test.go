// browser_test.go: the full UI → API → guest → UI loop, driven through a real
// headless Chromium (chromedp). Everything is the production code path except
// the two things CI cannot run:
//
//   - libvirt: fakeVM (Run/Stop are recorded, Screenshot returns a real PNG)
//   - the Windows OS readings: winFake feeds the REAL internal/agent session
//     loop, which talks HTTP to the REAL guest API like the service in the VM
//
// The LLM is an httptest server speaking /chat/completions. Guest browsing is
// a real HTTP request through the real MITM proxy to a real upstream.
//
// Skipped when no Chromium/Chrome is installed. Set CHERRY_E2E_ARTIFACTS=<dir>
// to keep screenshots of each step as reviewable evidence.
package e2e

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"

	"github.com/anubhavg-icpl/cherry/internal/agent"
	"github.com/anubhavg-icpl/cherry/internal/ai"
	"github.com/anubhavg-icpl/cherry/internal/analysis"
	"github.com/anubhavg-icpl/cherry/internal/capture"
	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/guestapi"
	"github.com/anubhavg-icpl/cherry/internal/malcfg"
	"github.com/anubhavg-icpl/cherry/internal/session"
	"github.com/anubhavg-icpl/cherry/internal/vm"
	"github.com/anubhavg-icpl/cherry/internal/web"
)

// winFake stands in for Toolhelp32 / the TCP table / the registry. It starts
// as a quiet desktop; infect() then adds what a sample would do.
type winFake struct {
	mu    sync.Mutex
	procs []agent.Proc
	conns []agent.Conn
	regs  []agent.RegValue
}

func (w *winFake) Processes() ([]agent.Proc, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]agent.Proc(nil), w.procs...), nil
}
func (w *winFake) Conns() ([]agent.Conn, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]agent.Conn(nil), w.conns...), nil
}
func (w *winFake) Values() ([]agent.RegValue, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]agent.RegValue(nil), w.regs...), nil
}

func (w *winFake) infect() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.procs = append(w.procs, agent.Proc{PID: 4242, PPID: 100, Name: "evil.exe",
		Path: `C:\Users\a\Desktop\temp\evil.exe`, Cmdline: `evil.exe --beacon <img src=x onerror=alert(1)>`})
	w.conns = append(w.conns, agent.Conn{LocalAddr: netip.MustParseAddr("192.168.222.2"), LocalPort: 49700,
		RemoteAddr: netip.MustParseAddr("8.8.8.8"), RemotePort: 4444, State: "Established", PID: 4242}) // 4444: T1571, owned by evil.exe, so its tree node is marked
	w.regs = append(w.regs, agent.RegValue{Path: `HKEY_USERS\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run`,
		Name: "evil", Value: `C:\Users\a\Desktop\temp\evil.exe`})
}

type pngVM struct {
	mu    sync.Mutex
	calls []string
}

func (f *pngVM) rec(s string)                         { f.mu.Lock(); f.calls = append(f.calls, s); f.mu.Unlock() }
func (f *pngVM) Setup(o, _, _ string) (string, error) { f.rec("setup " + o); return "ok", nil }
func (f *pngVM) InstallRun(o string) error            { f.rec("install " + o); return nil }
func (f *pngVM) FinishInstall(o string) error         { f.rec("finish " + o); return nil }
func (f *pngVM) Run(o string, _ bool) error           { f.rec("run " + o); return nil }
func (f *pngVM) Stop(o string) error                  { f.rec("stop " + o); return nil }
func (f *pngVM) HostIP(string) string                 { return "192.168.222.1" }
func (f *pngVM) LaunchViewer() error                  { return nil }
func (f *pngVM) Screenshot(string) ([]byte, error) {
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	img.Set(1, 1, color.RGBA{200, 0, 0, 255})
	var b bytes.Buffer
	err := png.Encode(&b, img)
	return b.Bytes(), err
}
func (f *pngVM) called(s string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == s {
			return true
		}
	}
	return false
}

// browserOpts are the Chromium options of every browser-driven test.
// Headless by default (CI, agents); CHERRY_E2E_HEADFUL=1 opens a visible
// window on the desktop so a person can watch the test drive Cherry.
func browserOpts(t *testing.T, browser string) []chromedp.ExecAllocatorOption {
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(browser), chromedp.UserDataDir(t.TempDir()), chromedp.WindowSize(1400, 1000))
	if os.Getenv("CHERRY_E2E_HEADFUL") != "" {
		opts = append(opts, chromedp.Flag("headless", false), chromedp.Flag("hide-scrollbars", false), chromedp.Flag("mute-audio", false))
		// The platform of the session actually running: a chromium-flags.conf
		// forcing --ozone-platform=wayland makes Chromium exit under X11.
		if os.Getenv("WAYLAND_DISPLAY") == "" && os.Getenv("DISPLAY") != "" {
			opts = append(opts, chromedp.Flag("ozone-platform", "x11"))
		}
	}
	return opts
}

func findBrowser() string {
	for _, b := range []string{"chromium", "chromium-browser", "google-chrome-stable", "google-chrome"} {
		if p, err := exec.LookPath(b); err == nil {
			return p
		}
	}
	return ""
}

func TestUIToAPIToGuestAgentAndBackEndToEnd(t *testing.T) {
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

	// ---- the host stack, wired like cmd/cherry ----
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
	var aiPrompt string
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		aiPrompt = string(b)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"x","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Malicious: a Run key pointing at a dropped exe is persistence."}}]}`)
	}))
	defer llm.Close()
	fvm := &pngVM{}
	vncAddr, vncEvents := fakeRFB(t)
	ui := web.New(web.Deps{Cfg: cfg, Store: store, VM: fvm, Builder: enr, AI: ai.New(llm.URL+"/v1", "m"),
		InstallCommand: vm.InstallCommand, Logf: t.Logf, VNCAddr: vncAddr})
	defer ui.Close()
	uiSrv := httptest.NewServer(ui)
	defer uiSrv.Close()
	guestSrv := httptest.NewServer((&guestapi.Server{Store: store, AgentExe: cfg.AgentExe(),
		SampleZip: cfg.CurrentZip(), RunURL: cfg.CurrentURL(), CACert: ca.CertDER(), InstallCommand: vm.InstallCommand, DropsDir: cfg.DropsDir}).Handler())
	defer guestSrv.Close()
	proxy := capture.NewProxy(ca, func(typ string, data []byte) error {
		if _, active := store.Current(); !active {
			return nil
		}
		_, err := store.Append(typ, data)
		return err
	})
	proxy.AllowPrivate = true // the "internet" below is a loopback upstream
	proxyLn, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	go proxy.Serve(ctx, proxyLn)

	// ---- the guest: the real agent session loop with fast intervals ----
	win := &winFake{procs: []agent.Proc{{PID: 4, Name: "System"}, {PID: 100, PPID: 4, Name: "explorer.exe", Path: `C:\Windows\explorer.exe`}}}
	desktop := t.TempDir()
	appdata := t.TempDir() // the agent's watched folder (#18)
	opened := make(chan string, 4)
	ag, err := agent.New(agent.Config{BaseURL: guestSrv.URL, Dest: desktop,
		Sources: agent.Sources{Procs: win, Net: win, Reg: win}, Logf: t.Logf,
		Files:    []agent.FileRoot{{Dir: appdata, Depth: 3}},
		OpenURL:  func(u, _ string) error { opened <- u; return nil }, // no real browser on the test machine
		PollIdle: 100 * time.Millisecond, PollActive: 200 * time.Millisecond,
		TreeEvery: 150 * time.Millisecond, SniffEvery: 100 * time.Millisecond, FileEvery: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	agentDone := make(chan struct{})
	go func() { ag.Run(ctx); close(agentDone) }()

	// ---- the sample the analyst uploads ----
	sample := filepath.Join(t.TempDir(), "sample.zip")
	{
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		w, _ := zw.Create("evil.exe")
		w.Write([]byte("MZ not really"))
		zw.Close()
		os.WriteFile(sample, b.Bytes(), 0o644)
	}

	// ---- the analyst's browser ----
	actx, acancel := chromedp.NewExecAllocator(ctx, browserOpts(t, browser)...)
	defer acancel()
	bctx, bcancel := chromedp.NewContext(actx, chromedp.WithLogf(t.Logf))
	defer bcancel()
	type step = chromedp.Action[chromedp.Void]
	shot := func(name string) step {
		return func(c context.Context, tg *chromedp.Target) (chromedp.Void, error) {
			if artifacts == "" {
				return chromedp.Void{}, nil
			}
			buf, err := chromedp.FullScreenshot(90)(c, tg)
			if err != nil {
				return chromedp.Void{}, err
			}
			os.MkdirAll(artifacts, 0o755)
			return chromedp.Void{}, os.WriteFile(filepath.Join(artifacts, name+".png"), buf, 0o644)
		}
	}
	waitJS := func(js string) step {
		return chromedp.Poll[chromedp.Void](js, chromedp.WithPollingInterval(100*time.Millisecond),
			chromedp.WithPollingTimeout(30*time.Second))
	}
	text := func(id string) string {
		s, err := chromedp.Run(bctx, chromedp.Text(chromedp.ID(id)))
		if err != nil {
			t.Fatalf("read #%s: %v", id, err)
		}
		return s
	}
	tab := func(name string) step { return chromedp.Click(chromedp.CSS(`[data-tab="` + name + `"]`)) }
	if err := chromedp.Do(bctx, chromedp.Navigate("about:blank")); err != nil {
		t.Fatalf("start browser: %v", err)
	}
	// A dialog would mean guest data was executed as markup (the sample's
	// command line below carries an XSS payload).
	var dialogMu sync.Mutex
	var dialog string
	go func() {
		for ev, err := range chromedp.Events(bctx, page.JavascriptDialogOpening) {
			if err != nil {
				return
			}
			dialogMu.Lock()
			dialog = ev.Message
			dialogMu.Unlock()
			chromedp.Call(bctx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: true})
		}
	}()

	// Step 1: UI → API: upload the sample and run.
	if err := chromedp.Do(bctx,
		chromedp.Navigate(uiSrv.URL),
		chromedp.WaitVisible(chromedp.ID("b-run")),
		chromedp.SetValue(chromedp.ID("os"), "win10"),
		chromedp.SetUploadFiles(chromedp.ID("sample"), []string{sample}),
		shot("1-before-run"),
		chromedp.Click(chromedp.ID("b-run")),
		waitJS(`document.getElementById("out").textContent.includes("Session ")`),
		shot("1b-running"),
	); err != nil {
		t.Fatalf("run from UI: %v", err)
	}
	out := text("out")
	id, active := store.Current()
	if !active || !strings.Contains(out, id) {
		t.Fatalf("UI says %q, store session %q active=%v", out, id, active)
	}
	if !fvm.called("run win10") {
		t.Fatal("Run click did not reach the VM layer")
	}

	// Step 1b (#16): the default 2-minute limit shows as a countdown, and
	// "+1 min" really moves the server's deadline.
	if err := chromedp.Do(bctx,
		waitJS(`!document.getElementById("timer").hidden && /^[12]:\d\d left$/.test(document.getElementById("tleft").textContent)`),
		chromedp.Click(chromedp.ID("b-extend")),
		waitJS(`/^[23]:\d\d left$/.test(document.getElementById("tleft").textContent) && !document.getElementById("b-extend").disabled`),
	); err != nil {
		t.Fatalf("run timer: %v (shown %q)", err, text("tleft"))
	}
	var st struct {
		Remaining int64 `json:"remaining_ms"`
	}
	if r, err := http.Get(uiSrv.URL + "/api/state"); err == nil {
		json.NewDecoder(r.Body).Decode(&st)
		r.Body.Close()
	}
	if st.Remaining < 150_000 || st.Remaining > 180_000 {
		t.Fatalf("server time left after +1 min = %d ms, want ~180000", st.Remaining)
	}

	// Step 2: API → guest: the agent sees the session, fetches and unpacks the sample.
	waitFor(t, 10*time.Second, "agent to extract the uploaded sample", func() bool {
		b, err := os.ReadFile(filepath.Join(desktop, "evil.exe"))
		return err == nil && string(b) == "MZ not really"
	})
	waitFor(t, 10*time.Second, "agent's baseline process tree", func() bool { return hasType(store, id, "proctree") })

	// Step 3: the "sample" acts: new process, persistence, dropped file, C2 connection, HTTP beacon.
	win.infect()
	time.Sleep(300 * time.Millisecond) // past the file baseline scan
	if err := os.WriteFile(filepath.Join(appdata, "payload.dll"), []byte("MZ dropped payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	upstreamLn, err := net.Listen("tcp", "127.0.0.2:0") // not on the exclusion list, unlike 127.0.0.1
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	upstream := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "c2-ok") })}
	go upstream.Serve(upstreamLn)
	defer upstream.Close()
	req, _ := http.NewRequest("POST", "http://"+proxyLn.Addr().String()+"/beacon?id=42", strings.NewReader("victim=lab-vm"))
	req.Host = upstreamLn.Addr().String()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(res.Body); string(b) != "c2-ok" {
		t.Fatalf("MITM proxy did not relay the upstream answer: %q", b)
	}
	res.Body.Close()

	// Step 4: guest → API → UI: live polling renders every kind of card.
	if err := chromedp.Do(bctx,
		tab("activity"),
		waitJS(`["net","proc","reg","file","http"].every(k => document.querySelectorAll("#row-"+k+" .card").length >= 1)`),
		shot("2-analysis-live"),
	); err != nil {
		t.Fatalf("live analysis cards never appeared: %v", err)
	}
	page := text("tab-activity")
	for _, want := range []string{"evil.exe --beacon <img src=x onerror=alert(1)>", "United States", "/beacon?id=42", "victim=lab-vm"} {
		if !strings.Contains(page, want) {
			t.Errorf("analysis tab is missing %q:\n%s", want, page)
		}
	}

	// Step 4a (#18): the dropped file's card offers its bytes, which download
	// byte-exact from the link the page built.
	if err := chromedp.Do(bctx, waitJS(`document.querySelector("#row-file .card a.dl") !== null`)); err != nil {
		t.Fatalf("no download on the dropped file's card: %v (%s)", err, text("row-file"))
	}
	dlHref, err := chromedp.Run(bctx, chromedp.Evaluate[string](`document.querySelector("#row-file .card a.dl").getAttribute("href")`))
	if err != nil {
		t.Fatal(err)
	}
	dres, err := http.Get(uiSrv.URL + dlHref)
	if err != nil {
		t.Fatal(err)
	}
	dropped, _ := io.ReadAll(dres.Body)
	dres.Body.Close()
	if string(dropped) != "MZ dropped payload" || dres.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("download %s: %q %v", dlHref, dropped, dres.Header)
	}

	// Step 4b (#20): the Run key card carries its ATT&CK chip and the
	// verdict banner names it as a reason.
	if err := chromedp.Do(bctx,
		waitJS(`[...document.querySelectorAll("#row-reg .card .tag")].some(t => t.textContent === "T1547.001")`),
		waitJS(`!document.getElementById("verdict").hidden && document.getElementById("verdict-reasons").textContent.includes("T1547.001 Registry Run Keys")`),
	); err != nil {
		t.Fatalf("ATT&CK tags / verdict not shown: %v (verdict %q)", err, text("verdict"))
	}
	// Step 4b' (#32): the ATT&CK tab puts the Run key under both of its
	// tactics; clicking it lists the registry card that triggered it.
	if err := chromedp.Do(bctx,
		chromedp.Click(chromedp.ID("t-matrix")),
		waitJS(`(() => { const cols = [...document.querySelectorAll("#matrix .col")];
			const has = name => cols.some(c => c.querySelector("h3").firstChild.textContent === name && c.querySelector('[data-tech="T1547.001"]'));
			return cols.length === 15 && has("Persistence") && has("Privilege Escalation"); })()`),
		chromedp.Click(chromedp.CSS(`#matrix [data-tech="T1547.001"]`)),
		waitJS(`document.getElementById("modal-title").textContent === "T1547.001 Registry Run Keys / Startup Folder" &&
			[...document.querySelectorAll("#modal-body .card .tag")].some(t => t.textContent === "T1547.001")`),
		chromedp.Click(chromedp.ID("modal-close")),
		chromedp.Click(chromedp.ID("t-activity")),
	); err != nil {
		t.Fatalf("ATT&CK matrix: %v (matrix %q)", err, text("matrix"))
	}

	// Step 4c (#21): the verdict shows the sample's SHA-256, and the HTML
	// report link downloads the session with the same verdict and hash.
	if err := chromedp.Do(bctx, waitJS(`!document.getElementById("sample-id").hidden`)); err != nil {
		t.Fatalf("sample hash not shown: %v", err)
	}
	href, err1 := chromedp.Run(bctx, chromedp.Evaluate[string](`document.getElementById("exp-html").getAttribute("href")`))
	sid, err2 := chromedp.Run(bctx, chromedp.Evaluate[string](`document.getElementById("sample-id").textContent`))
	if err1 != nil || err2 != nil {
		t.Fatalf("export link: %v %v", err1, err2)
	}
	// The page starts the sample by default; the line says so, and names
	// the guest the session was bound to (session/guest.go).
	sid, auto, ok2 := strings.Cut(sid, " · started ")
	_, hash, ok := strings.Cut(sid, " · SHA-256 ")
	if !ok || !ok2 || len(hash) != 64 || auto != "evil.exe automatically · guest 127.0.0.1" {
		t.Fatalf("sample line %q, autorun %q", sid, auto)
	}
	rres, err := http.Get(uiSrv.URL + href)
	if err != nil {
		t.Fatal(err)
	}
	rep, _ := io.ReadAll(rres.Body)
	rres.Body.Close()
	if rres.StatusCode != 200 || !strings.Contains(string(rep), hash) || !strings.Contains(string(rep), "T1547.001") ||
		strings.Contains(string(rep), "<img src=x") {
		t.Fatalf("HTML report from the UI link (%s): %d\n%s", href, rres.StatusCode, rep)
	}

	// Step 4d: the IOCs tab lists the sample's and the drop's SHA-256 (from
	// /iocs = export.Collect), each with a copy button.
	dropSum := sha256.Sum256([]byte("MZ dropped payload"))
	dropHash := hex.EncodeToString(dropSum[:])
	if err := chromedp.Do(bctx,
		tab("iocs"),
		waitJS(`(() => { const v = [...document.querySelectorAll('#iocs .ioc[data-ioc=files] li .v')].map(e => e.textContent);
			return v.includes("`+hash+`") && v.includes("`+dropHash+`"); })()`),
		waitJS(`!document.getElementById("ioc-copy-all").disabled && document.getElementById("c-iocs").textContent !== "0"`),
		shot("2c-iocs"),
		// The fake guest's connection to 8.8.8.8 is the one public address.
		chromedp.Click(chromedp.ID("ioc-defang")),
		waitJS(`[...document.querySelectorAll('#iocs .ioc[data-ioc=ips] li .v')].map(e => e.textContent).join() === "8[.]8[.]8[.]8"`),
		chromedp.Click(chromedp.ID("ioc-defang")),
		tab("activity"),
	); err != nil {
		t.Fatalf("IOCs tab: %v (iocs %q)", err, text("iocs"))
	}

	// Step 4e (#39): a malware configuration, recorded here the way
	// malcfg.Scanner records one, is a card in the Malware configuration
	// lane, and the IOCs tab says which of its C2 servers it names: 8.8.8.8 is
	// also the fake guest's connection, c2.example.net only the configuration.
	// The mutex is hostile on purpose: it must stay text.
	tls := true
	cfgEvent, _ := json.Marshal(malcfg.Config{SHA256: hash, Family: "Remcos", Source: "SETTINGS resource of the PE file",
		C2:     []malcfg.Endpoint{{Host: "8.8.8.8", Port: 2404, TLS: &tls, Raw: "8.8.8.8:2404:1"}, {Host: "c2.example.net", Port: 2405, Raw: "c2.example.net:2405"}},
		Fields: []malcfg.Field{{Key: "Botnet name", Value: "RemoteHost"}, {Key: "Mutex", Value: "<img src=x onerror=alert(5)>"}}})
	if err := store.AppendTo(id, malcfg.EventType, cfgEvent); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Do(bctx,
		tab("activity"),
		waitJS(`document.querySelectorAll("#row-config .card").length === 1 && document.getElementById("n-config").textContent === "1"`),
		shot("2d-config"),
		tab("iocs"),
		waitJS(`(() => { const note = (kind, value) => { const li = [...document.querySelectorAll('#iocs .ioc[data-ioc=' + kind + '] li')].find(l => l.querySelector(".v").textContent === value);
			return li && li.querySelector(".what") && li.querySelector(".what").textContent; };
			return note("domains", "c2.example.net") === "C2 server in the Remcos configuration (port 2405)" &&
				note("ips", "8.8.8.8") === "C2 server in the Remcos configuration (port 2404)"; })()`),
		shot("2e-iocs-c2"),
		tab("activity"),
	); err != nil {
		t.Fatalf("configuration lane / IOC notes: %v (lane %q, iocs %q)", err, text("row-config"), text("iocs"))
	}
	if card := text("row-config"); !strings.Contains(card, "Remcos") || !strings.Contains(card, "8.8.8.8:2404 (TLS)") ||
		!strings.Contains(card, "c2.example.net:2405") || !strings.Contains(card, "<img src=x onerror=alert(5)>") {
		t.Errorf("configuration card shows %q", card)
	}

	// Step 5: process tree tab shows the sample under explorer.
	if err := chromedp.Do(bctx,
		tab("tree"),
		waitJS(`document.getElementById("tree").textContent.includes("evil.exe")`),
		shot("3-process-tree"),
	); err != nil {
		t.Fatalf("process tree: %v", err)
	}
	if tree := text("tree"); !strings.Contains(tree, "4242") {
		t.Errorf("tree lacks the sample PID: %q", tree)
	}
	// Step 5a: the connection evil.exe owns (OwningProcess 4242, port 4444)
	// marks its node suspicious with a T1571 chip that opens that card; the
	// Run key write names no process, so no node carries T1547.001.
	if err := chromedp.Do(bctx,
		waitJS(`(() => { const n = [...document.querySelectorAll("#tree .node")].find(d => d.querySelector("b").textContent === "evil.exe");
			return n && (n.querySelector(".lvl") || {}).textContent === "suspicious" && n.querySelector('.chip[data-tech="T1571"]'); })()`),
		waitJS(`!document.querySelector('#tree .chip[data-tech="T1547.001"]')`),
		shot("3a-process-tree-marks"),
		chromedp.Click(chromedp.CSS(`#tree .chip[data-tech="T1571"]`)),
		waitJS(`document.getElementById("modal-title").textContent === "T1571 Non-Standard Port · evil.exe (4242)" &&
			document.querySelectorAll("#modal-body .card").length === 1 &&
			document.querySelector("#modal-body .card").textContent.includes("evil")`),
		chromedp.Click(chromedp.ID("modal-close")),
	); err != nil {
		t.Fatalf("process tree marks: %v (tree %q, modal %q)", err, text("tree"), text("modal-body"))
	}

	// Step 5b: View Detail shows the raw event the agent posted.
	if err := chromedp.Do(bctx,
		tab("activity"),
		chromedp.Click(chromedp.CSS(`#row-proc .card .btns button:nth-child(1)`)),
		waitJS(`document.getElementById("modal").style.display !== "none" && document.getElementById("modal-body").textContent.length > 0`),
		shot("3b-view-detail"),
		chromedp.Click(chromedp.ID("modal-close")),
	); err != nil {
		t.Fatalf("view detail: %v", err)
	}

	// Step 6: UI → API → LLM: AI verdict on the registry card.
	if err := chromedp.Do(bctx,
		tab("activity"),
		chromedp.Click(chromedp.CSS(`#row-reg .card .btns button:nth-child(2)`)),
		waitJS(`document.querySelector("#modal-body [data-verdict]") !== null`),
		shot("4-ai-verdict"),
	); err != nil {
		t.Fatalf("AI verdict: %v", err)
	}
	if verdict := text("modal-body"); !strings.HasPrefix(verdict, "Malicious") || !strings.Contains(verdict, "Run key") {
		t.Errorf("verdict modal = %q", verdict)
	}
	if !strings.Contains(aiPrompt, "CurrentVersion") {
		t.Errorf("LLM did not receive the registry card summary: %s", aiPrompt)
	}

	// Step 7: UI → API → guest: Stop ends the session; the agent stands down.
	if err := chromedp.Do(bctx,
		chromedp.Click(chromedp.ID("modal-close")),
		tab("run"),
		chromedp.Click(chromedp.ID("b-stop")),
		waitJS(`!document.getElementById("b-stop").disabled`),
		shot("4b-stopped"),
	); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if _, active := store.Current(); active {
		t.Fatal("session still active after Stop")
	}
	waitFor(t, 5*time.Second, "VM stop", func() bool { return fvm.called("stop win10") })
	time.Sleep(400 * time.Millisecond) // > PollActive: let the agent notice "no"
	before := countEvents(store, id)
	time.Sleep(time.Second) // 10 sniff ticks: a still-running collector would post
	if after := countEvents(store, id); after != before {
		t.Errorf("agent kept posting after Stop: %d → %d events", before, after)
	}

	// Step 8: replay of the finished session, plus a recorded screenshot.
	if err := chromedp.Do(bctx,
		chromedp.Reload(),
		waitJS(`document.querySelectorAll("#replay option").length >= 2`),
	); err != nil {
		t.Fatalf("replay list: %v", err)
	}
	if _, err := chromedp.Run(bctx, chromedp.Evaluate[bool](`(()=>{const s=document.getElementById("replay"); s.value=`+jsString(id)+`; s.dispatchEvent(new Event("change")); return true})()`)); err != nil {
		t.Fatalf("select replay: %v", err)
	}
	// Replay opens at 0s (nothing yet), so drag the time slider to the end the
	// way an analyst would; that also loads the screenshot panel.
	if err := chromedp.Do(bctx,
		waitJS(`!document.getElementById("slider").disabled`), // max may be 0: a run this fast fits in one second
		chromedp.Evaluate[chromedp.Void](`(()=>{const s=document.getElementById("slider"); s.value=s.max; s.dispatchEvent(new Event("input"))})()`),
		tab("activity"),
		waitJS(`document.querySelectorAll("#row-proc .card").length >= 1 && document.getElementById("shot").style.display === "block"`),
		shot("5-replay"),
	); err != nil {
		diag, _ := chromedp.Run(bctx, chromedp.Evaluate[string](`JSON.stringify({max: document.getElementById("slider").max, val: document.getElementById("slider").value, sel: document.getElementById("replay").value, proc: document.querySelectorAll("#row-proc .card").length, shot: document.getElementById("shot").style.display, src: document.getElementById("shotimg").src})`))
		t.Fatalf("replay: %v; page state %s", err, diag)
	}
	// Step 9: the same replay in dark mode, then at phone width (390px). The
	// overflow check always runs: a value or layout wider than the screen
	// makes the whole page scroll sideways on a phone.
	if err := chromedp.Do(bctx,
		func(c context.Context, tg *chromedp.Target) (chromedp.Void, error) {
			_, err := chromedp.Call(c, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{
				Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: "dark"}}})
			return chromedp.Void{}, err
		},
		shot("6-dark-replay"),
		chromedp.EmulateViewport(390, 844, chromedp.EmulateScale(2)),
		shot("7-phone-activity"),
		tab("tree"),
		shot("7b-phone-tree"),
		tab("run"),
		shot("7c-phone-run"),
	); err != nil {
		t.Fatalf("dark/phone views: %v", err)
	}
	for _, name := range []string{"run", "activity", "tree"} {
		if err := chromedp.Do(bctx, tab(name)); err != nil {
			t.Fatalf("tab %s: %v", name, err)
		}
		wide, err := chromedp.Run(bctx, chromedp.Evaluate[bool](`document.documentElement.scrollWidth > window.innerWidth`))
		if err != nil {
			t.Fatal(err)
		}
		if wide {
			t.Errorf("%s tab scrolls sideways at 390px", name)
		}
	}

	res, err = http.Get(uiSrv.URL + "/api/sessions/" + id + "/screenshot")
	if err != nil || res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/png" {
		t.Errorf("no screenshot was recorded for the session (%v)", err)
	}
	if res != nil {
		res.Body.Close()
	}
	// Step 10 (#22): name and tag the replayed session from the Edit dialog,
	// then delete it (two clicks); it leaves the picker and the disk.
	if err := chromedp.Do(bctx,
		chromedp.Click(chromedp.ID("b-meta")),
		chromedp.WaitVisible(chromedp.ID("m-name")),
		chromedp.SetValue(chromedp.ID("m-name"), "Beacon <b>test</b>"),
		chromedp.SetValue(chromedp.ID("m-tags"), "C2, dropper"),
		chromedp.Click(chromedp.ID("m-save")),
		waitJS(`document.getElementById("replay").selectedOptions[0].textContent.startsWith("Beacon <b>test</b> (") &&
			document.getElementById("replay").selectedOptions[0].textContent.endsWith("[c2, dropper]")`),
		chromedp.Click(chromedp.ID("b-meta")),
		chromedp.WaitVisible(chromedp.ID("m-delete")),
		chromedp.Click(chromedp.ID("m-delete")),
		chromedp.Click(chromedp.ID("m-delete")),
		waitJS(`![...document.getElementById("replay").options].some(o => o.value === `+jsString(id)+`) && document.getElementById("replay").value === ""`),
	); err != nil {
		t.Fatalf("name/tag/delete from the UI: %v", err)
	}
	if evs, _ := store.Load(id); len(evs) != 0 {
		t.Fatalf("deleted session still has %d events on disk", len(evs))
	}

	// Step 11 (#19): a URL run from the Run tab: the agent opens exactly that
	// URL, and the Activity tab names the run by its URL.
	const phish = "https://phish.example/login?next=%2Fhome"
	if err := chromedp.Do(bctx,
		chromedp.EmulateViewport(1280, 900),
		tab("run"),
		chromedp.Evaluate[chromedp.Void](`document.getElementById("sample").value = ""`),
		chromedp.SetValue(chromedp.ID("url"), phish),
		chromedp.Click(chromedp.ID("b-run")),
		waitJS(`document.getElementById("out").textContent.includes("Running https://phish.example/login")`),
	); err != nil {
		t.Fatalf("URL run from the UI: %v (out %q)", err, text("out"))
	}
	select {
	case u := <-opened:
		if u != phish {
			t.Fatalf("agent opened %q, want %q", u, phish)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the agent never opened the submitted URL")
	}
	if err := chromedp.Do(bctx, tab("activity"),
		waitJS(`document.getElementById("sample-id").textContent === "URL run · `+phish+` · guest 127.0.0.1"`)); err != nil {
		t.Fatalf("URL run not shown on Activity: %v (%q)", err, text("sample-id"))
	}
	if r := must(http.Post(uiSrv.URL+"/api/stop", "application/json", strings.NewReader(`{"os":"win10"}`))); r.StatusCode != 200 {
		t.Fatalf("stop URL run: %d", r.StatusCode)
	}

	// Step 12 (#15): the Screen tab shows the VM's display and drives it:
	// the pixels drawn are the server's, a click is a left-button press at
	// the clicked desktop pixel, typed keys arrive as X11 keysyms.
	if err := chromedp.Do(bctx, tab("screen"),
		waitJS(`document.getElementById("vnc-status").textContent === "Connected: cherry-test"`),
		waitJS(`(() => { const d = document.getElementById("vnc").getContext("2d").getImageData(0, 0, 2, 1).data;
			return d[0] === 255 && d[1] === 0 && d[4] === 0 && d[5] === 255; })()`),
	); err != nil {
		t.Fatalf("Screen tab: %v (%q)", err, text("vnc-status"))
	}
	if err := chromedp.Do(bctx, chromedp.Click(chromedp.ID("vnc")), chromedp.SendKeys(chromedp.ID("vnc"), "a\r")); err != nil {
		t.Fatalf("input to the Screen tab: %v", err)
	}
	want := map[string]bool{"key 1 61": false, "key 0 61": false, "key 1 ff0d": false}
	var pressed bool
	for deadline := time.After(15 * time.Second); !pressed || slices.Contains(slices.Collect(maps.Values(want)), false); {
		select {
		case ev := <-vncEvents:
			if _, ok := want[ev]; ok {
				want[ev] = true
			}
			var m, x, y int
			if n, _ := fmt.Sscanf(ev, "ptr %d %d %d", &m, &x, &y); n == 3 && m == 1 && x > 24 && x < 40 && y > 16 && y < 32 {
				pressed = true
			}
		case <-deadline:
			t.Fatalf("VNC input: left press at the centre %v, keys %v", pressed, want)
		}
	}

	dialogMu.Lock()
	if dialog != "" {
		t.Errorf("a JavaScript dialog opened: guest data was executed as markup (%q)", dialog)
	}
	dialogMu.Unlock()
	cancel()
	<-agentDone
}

func waitFor(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func hasType(s *session.Store, id, typ string) bool {
	evs, _ := s.Load(id)
	for _, e := range evs {
		if e.Type == typ {
			return true
		}
	}
	return false
}

func countEvents(s *session.Store, id string) int {
	evs, _ := s.Load(id)
	return len(evs)
}

func jsString(s string) string { b, _ := json.Marshal(s); return string(b) }
