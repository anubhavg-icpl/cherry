// Package e2e drives the whole host stack as the guest and the analyst would:
// real guestapi, session store, capture proxy, analysis (with the shipped db/
// files), web UI and ai client. Only libvirt (fakeVM) and Ollama (an httptest
// server speaking /chat/completions) are faked, because neither runs in CI.
//
// One test, one story: start a run from the UI, let the "guest" fetch its
// script and sample and post telemetry, push HTTP through the MITM proxy, then
// read it all back through the UI API and ask the AI for a verdict.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/anubhavg-icpl/cherry/internal/ai"
	"github.com/anubhavg-icpl/cherry/internal/analysis"
	"github.com/anubhavg-icpl/cherry/internal/capture"
	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/guestapi"
	"github.com/anubhavg-icpl/cherry/internal/session"
	"github.com/anubhavg-icpl/cherry/internal/vm"
	"github.com/anubhavg-icpl/cherry/internal/web"
)

type fakeVM struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeVM) rec(s string)                            { f.mu.Lock(); f.calls = append(f.calls, s); f.mu.Unlock() }
func (f *fakeVM) Setup(o, iso, ip string) (string, error) { f.rec("setup " + o); return "ok", nil }
func (f *fakeVM) InstallRun(o string) error               { f.rec("install " + o); return nil }
func (f *fakeVM) FinishInstall(o string) error            { f.rec("finish " + o); return nil }
func (f *fakeVM) Run(o string) error                      { f.rec("run " + o); return nil }
func (f *fakeVM) Stop(o string) error                     { f.rec("stop " + o); return nil }
func (f *fakeVM) HostIP(string) string                    { return "192.168.222.1" }
func (f *fakeVM) LaunchViewer() error                     { return nil }
func (f *fakeVM) Screenshot(string) ([]byte, error) {
	// 1x1 PNG: the loop only stores bytes, it does not decode them.
	return []byte("\x89PNG\r\n\x1a\n"), nil
}

func TestGuestTelemetryAndHTTPCaptureReachTheAnalystUI(t *testing.T) {
	root := t.TempDir()
	repo, _ := filepath.Abs("../..")
	cfg := config.Config{Root: root}
	for _, d := range []string{"db/sessions", "config"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	os.MkdirAll(filepath.Dir(cfg.AgentExe()), 0o755)
	os.WriteFile(cfg.AgentExe(), []byte("MZagent"), 0o644)

	// --- wire the real stack (same wiring as cmd/cherry) ---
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

	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"x","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"<think>hmm</think>The action is **malicious**: Run-key persistence."}}]}`)
	}))
	defer llm.Close()

	fvm := &fakeVM{}
	ui := web.New(web.Deps{Cfg: cfg, Store: store, VM: fvm, Builder: enr, AI: ai.New(llm.URL+"/v1", "m"),
		InstallCommand: vm.InstallCommand, Logf: t.Logf})
	defer ui.Close()
	uiSrv := httptest.NewServer(ui)
	defer uiSrv.Close()

	guestSrv := httptest.NewServer((&guestapi.Server{Store: store, AgentExe: cfg.AgentExe(),
		SampleZip: cfg.CurrentZip(), RunURL: cfg.CurrentURL(), CACert: ca.CertDER(), InstallCommand: vm.InstallCommand}).Handler())
	defer guestSrv.Close()

	proxy := capture.NewProxy(ca, func(typ string, data []byte) error { _, err := store.Append(typ, data); return err })
	proxy.AllowPrivate = true // upstream below is on 127.0.0.1
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go proxy.Serve(ctx, ln)

	// --- analyst: upload sample and run ---
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	mw.WriteField("os", "win10")
	fw, _ := mw.CreateFormFile("sample", "sample.zip")
	fw.Write([]byte("PK\x03\x04sample"))
	mw.Close()
	res := must(http.Post(uiSrv.URL+"/api/run", mw.FormDataContentType(), &mp))
	var run struct{ Session string }
	decode(t, res, &run)
	if run.Session == "" {
		t.Fatal("run returned no session id")
	}

	// --- guest: bootstrap, poll session, fetch sample and CA ---
	if s := body(t, guestSrv.URL+"/install"); !strings.Contains(s, "/agent.exe") || !strings.Contains(s, "install -host") {
		t.Fatalf("bootstrap = %q", s)
	}
	if body(t, guestSrv.URL+"/agent.exe") != "MZagent" {
		t.Fatal("guest could not download the agent")
	}
	if got := body(t, guestSrv.URL+"/currentsession"); got != run.Session {
		t.Fatalf("guest sees session %q, UI started %q", got, run.Session)
	}
	if body(t, guestSrv.URL+"/download") != "PK\x03\x04sample" {
		t.Fatal("guest did not receive the uploaded sample")
	}
	if len(body(t, guestSrv.URL+"/ca.cer")) == 0 {
		t.Fatal("no CA for certutil")
	}

	// --- guest: telemetry, shaped like ConvertTo-Json output ---
	post := func(typ, js string) {
		r := must(http.Post(guestSrv.URL+"/api/post/"+typ, "application/json", strings.NewReader(js)))
		r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatalf("post %s: %d", typ, r.StatusCode)
		}
	}
	post("proctree", `[{"name":"explorer.exe","pid":100,"cmdline":"","childs":[]}]`)
	post("proc", `{"ProcessName":"evil","Id":4242,"Path":"C:\\evil.exe"}`)
	post("reg", `[{"PSPath":"HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","Name":"evil","Value":"C:\\evil.exe"}]`)
	post("net", `{"RemoteAddress":"8.8.8.8","RemotePort":443,"HostName":null,"OwningProcessName":"evil"}`)
	post("net", `{"RemoteAddress":"127.0.0.1","RemotePort":80,"OwningProcessName":"svchost"}`) // excluded
	post("proctree", `[{"name":"explorer.exe","pid":100,"childs":[{"name":"evil.exe","pid":4242,"cmdline":"evil -x","childs":[]}]}]`)

	// --- guest browses; traffic goes through the MITM proxy ---
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "c2-ok")
	}))
	defer upstream.Close()
	req, _ := http.NewRequest("POST", "http://"+ln.Addr().String()+"/beacon", strings.NewReader("id=42"))
	req.Host = strings.TrimPrefix(upstream.URL, "http://")
	pres := must(http.DefaultClient.Do(req))
	if b, _ := io.ReadAll(pres.Body); string(b) != "c2-ok" {
		t.Fatalf("proxy did not relay the upstream response: %q", b)
	}
	pres.Body.Close()

	// --- guest: a real DNS lookup through the DNS recorder (#17) ---
	resolver, _ := net.ListenPacket("udp", "127.0.0.1:0") // plays libvirt's dnsmasq
	defer resolver.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := resolver.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			r := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions,
				Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
					Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 66}}}}}
			b, _ := r.Pack()
			resolver.WriteTo(b, from)
		}
	}()
	dnsPC, _ := net.ListenPacket("udp", "127.0.0.1:0")
	dnsProxy := &capture.DNSProxy{Upstream: func(netip.Addr) (string, bool) { return resolver.LocalAddr().String(), true },
		Sink: func(typ string, data []byte) error { _, err := store.Append(typ, data); return err }}
	go dnsProxy.ServeUDP(ctx, dnsPC)
	{
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 77, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("c2.evil.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		qb, _ := q.Pack()
		c, _ := net.Dial("udp", dnsPC.LocalAddr().String())
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write(qb)
		buf := make([]byte, 1500)
		n, err := c.Read(buf)
		c.Close()
		var r dnsmessage.Message
		if err != nil || r.Unpack(buf[:n]) != nil || r.ID != 77 || len(r.Answers) != 1 {
			t.Fatalf("guest DNS lookup through the recorder failed: %v", err)
		}
	}

	evs, _ := store.Load(run.Session)
	var sawHTTP bool
	for _, e := range evs {
		if e.Type == "httpdump" && strings.Contains(string(e.Data), "/beacon") && strings.Contains(string(e.Data), "id=42") {
			sawHTTP = true
		}
	}
	if !sawHTTP {
		t.Fatal("MITM capture did not land in the session log")
	}

	// --- analyst: live view ---
	var view analysis.View
	decode(t, must(http.Get(uiSrv.URL+"/api/sessions/"+run.Session+"/view")), &view)
	if len(view.Proc) != 1 || len(view.Reg) != 1 {
		t.Fatalf("want 1 proc and 1 reg card, got %d/%d", len(view.Proc), len(view.Reg))
	}
	if len(view.Net) != 1 || !strings.Contains(field(view.Net[0], "Country"), "United States") {
		t.Fatalf("want one geolocated net card (loopback excluded), got %+v", view.Net)
	}
	if len(view.DNS) != 1 || view.DNS[0].Fields[0].Value != "c2.evil.test" || view.DNS[0].Fields[2].Value != "203.0.113.66" {
		t.Fatalf("want the guest's lookup as a DNS card, got %+v", view.DNS)
	}
	var tree []string
	for _, n := range view.Tree {
		tree = append(tree, n.Name+"@"+n.PID)
	}
	if !strings.Contains(strings.Join(tree, ","), "evil.exe@4242") {
		t.Fatalf("process tree missing the new child: %v", tree)
	}

	// --- analyst: AI verdict on the registry card ---
	aiReq, _ := json.Marshal(map[string]string{"summary": view.Reg[0].Summary})
	var verdict struct {
		Malicious   bool
		Explanation string
	}
	decode(t, must(http.Post(uiSrv.URL+"/api/ai", "application/json", bytes.NewReader(aiReq))), &verdict)
	if !verdict.Malicious {
		t.Fatalf("verdict = %+v", verdict)
	}

	// --- analyst: stop; the guest must see "no" ---
	stopReq := must(http.Post(uiSrv.URL+"/api/stop", "application/json", strings.NewReader(`{"os":"win10"}`)))
	stopReq.Body.Close()
	if got := body(t, guestSrv.URL+"/currentsession"); got != "no" {
		t.Fatalf("after stop guest sees %q", got)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		fvm.mu.Lock()
		calls := strings.Join(fvm.calls, ",")
		fvm.mu.Unlock()
		if strings.Contains(calls, "stop win10") {
			if !strings.HasPrefix(calls, "run win10") {
				t.Fatalf("vm calls = %s", calls)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("VM never stopped; calls = %s", calls)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func must(r *http.Response, err error) *http.Response {
	if err != nil {
		panic(err)
	}
	return r
}

func decode(t *testing.T, r *http.Response, v any) {
	t.Helper()
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != 200 {
		t.Fatalf("%s: %d %s", r.Request.URL.Path, r.StatusCode, b)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v in %s", r.Request.URL.Path, err, b)
	}
}

func body(t *testing.T, url string) string {
	t.Helper()
	r := must(http.Get(url))
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

func field(c analysis.Card, k string) string {
	for _, f := range c.Fields {
		if f.Key == k {
			return f.Value
		}
	}
	return ""
}
