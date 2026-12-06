package capture

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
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
)

type event struct {
	Url, Method string
	Headers     map[string]string
	Body        string
}

type recorder struct {
	mu sync.Mutex
	ev []event
}

func (r *recorder) sink(typ string, data []byte) error {
	var e event
	if err := json.Unmarshal(data, &e); err != nil || typ != "httpdump" {
		return errors.New("bad event")
	}
	r.mu.Lock()
	r.ev = append(r.ev, e)
	r.mu.Unlock()
	return nil
}

func (r *recorder) only(t *testing.T) event {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ev) != 1 {
		t.Fatalf("want exactly 1 event, got %d", len(r.ev))
	}
	return r.ev[0]
}

// startProxy runs a proxy on a plain listener (so SO_ORIGINAL_DST fails and the
// Host/SNI fallback is exercised) and returns its address and the CA.
func startProxy(t *testing.T, sink Sink, allowPrivate bool) (string, *CA) {
	t.Helper()
	return startProxyWith(t, sink, func(p *Proxy) { p.AllowPrivate = allowPrivate })
}

func startProxyWith(t *testing.T, sink Sink, set func(*Proxy)) (string, *CA) {
	t.Helper()
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy(ca, sink)
	set(p)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return after ctx cancel")
		}
	})
	return ln.Addr().String(), ca
}

func TestCAPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(a.CertDER()) != string(b.CertDER()) {
		t.Fatal("CA was regenerated on restart; guests that trusted the old one would break")
	}
	st, err := os.Stat(filepath.Join(dir, "ca.key"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("ca.key must be 0600, got %v (%v)", st.Mode().Perm(), err)
	}
}

func TestHalfPresentCAIsRefusedNotRegenerated(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreateCA(dir); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, "ca.key"))
	if _, err := LoadOrCreateCA(dir); err == nil {
		t.Fatal("silently replaced a CA whose key went missing")
	}
}

func TestMintedLeafValidForSNIAndChainsToCA(t *testing.T) {
	ca, _ := LoadOrCreateCA(t.TempDir())
	roots := x509.NewCertPool()
	root, _ := x509.ParseCertificate(ca.CertDER())
	roots.AddCert(root)
	for _, host := range []string{"evil.example.com", "203.0.113.7"} {
		tc, err := ca.leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tc.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots}); err != nil {
			t.Errorf("leaf for %s does not verify: %v", host, err)
		}
		if _, err := tc.Leaf.Verify(x509.VerifyOptions{DNSName: "other.example.com", Roots: roots}); err == nil && host == "evil.example.com" {
			t.Errorf("leaf for %s also valid for another name", host)
		}
		if again, _ := ca.leaf(host); again != tc {
			t.Errorf("leaf for %s not cached", host)
		}
	}
}

func TestPlainHTTPRequestIsForwardedAndRecorded(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Up", "1")
		w.WriteHeader(201)
		w.Write([]byte("real:" + string(b)))
	}))
	defer up.Close()
	rec := &recorder{}
	addr, _ := startProxy(t, rec.sink, true)

	req, _ := http.NewRequest("POST", "http://"+up.Listener.Addr().String()+"/p?q=1", strings.NewReader("hello\xff"))
	req.Header.Add("X-Multi", "a")
	req.Header.Add("X-Multi", "b")
	resp, err := (&http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, addr) // send everything to the proxy, as REDIRECT would
	}}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 201 || resp.Header.Get("X-Up") != "1" || string(body) != "real:hello\xff" {
		t.Fatalf("client did not get the real upstream response: %d %q", resp.StatusCode, body)
	}
	e := rec.only(t)
	if e.Url != "http://"+up.Listener.Addr().String()+"/p?q=1" || e.Method != "POST" || e.Body != "hello" || e.Headers["X-Multi"] != "a, b" {
		t.Fatalf("bad event: %+v", e)
	}
}

func TestTLSRequestIsInterceptedAndRecorded(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("secure-real"))
	}))
	defer up.Close()
	rec := &recorder{}
	addr, ca := startProxy(t, rec.sink, true)

	roots := x509.NewCertPool()
	root, _ := x509.ParseCertificate(ca.CertDER())
	roots.AddCert(root)
	c := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "secure.example.test"},
		DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, addr)
		},
	}}
	// URL host is the upstream (the fallback dial target); SNI names the minted leaf.
	resp, err := c.Post("https://"+up.Listener.Addr().String()+"/login", "text/plain", strings.NewReader("pw=1"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "secure-real" {
		t.Fatalf("got %q", body)
	}
	e := rec.only(t)
	if e.Url != "https://"+up.Listener.Addr().String()+"/login" || e.Body != "pw=1" {
		t.Fatalf("bad event: %+v", e)
	}
}

func TestBodyCappedAt64KiBButFullyForwarded(t *testing.T) {
	var got int
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = len(b)
	}))
	defer up.Close()
	rec := &recorder{}
	addr, _ := startProxy(t, rec.sink, true)
	big := strings.Repeat("a", 200<<10)
	req, _ := http.NewRequest("POST", "http://"+up.Listener.Addr().String()+"/", strings.NewReader(big))
	resp, err := (&http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, addr)
	}}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if e := rec.only(t); len(e.Body) != 64<<10 {
		t.Fatalf("recorded body is %d bytes, want %d", len(e.Body), 64<<10)
	}
	if got != len(big) {
		t.Fatalf("upstream got %d bytes, want the full %d", got, len(big))
	}
}

func TestSinkErrorDoesNotBreakProxying(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer up.Close()
	addr, _ := startProxy(t, func(string, []byte) error { return errors.New("disk full") }, true)
	req, _ := http.NewRequest("GET", "http://"+up.Listener.Addr().String()+"/", nil)
	resp, err := (&http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, addr)
	}}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); string(b) != "ok" || resp.StatusCode != 200 {
		t.Fatalf("sink error leaked into the response: %d %q", resp.StatusCode, b)
	}
}

func TestGuestCannotReachLoopbackOrLANThroughProxy(t *testing.T) {
	hit := false
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer up.Close()
	addr, _ := startProxy(t, (&recorder{}).sink, false) // guard ON, as in production
	req, _ := http.NewRequest("GET", "http://"+up.Listener.Addr().String()+"/", nil)
	resp, err := (&http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, addr)
	}}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadGateway || hit {
		t.Fatalf("proxy reached a private address: status %d, hit=%v", resp.StatusCode, hit)
	}
}

func TestStalledClientCannotWedgeShutdown(t *testing.T) {
	addr, _ := startProxy(t, (&recorder{}).sink, true)
	// Deliberately never closed here: the proxy side must drop it on shutdown by itself.
	if _, err := net.Dial("tcp", addr); err != nil {
		t.Fatal(err)
	}
}

// A CDN name with one dead address: the guest dialled the dead one, and the
// redirect already accepted its TCP handshake, so only the proxy can try
// the name's other addresses, as the guest's own client would have.
// 127.0.0.2 stands in for the dead address (nothing listens there), and
// "localhost" for the name, whose address 127.0.0.1 is live.
func TestDeadOriginalDestinationFallsBackToTheHostName(t *testing.T) {
	live, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	go func() {
		for {
			c, err := live.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(live.Addr().String())
	d := &net.Dialer{Timeout: 2 * time.Second}
	dead := "127.0.0.2:" + port
	if c, err := d.Dial("tcp", dead); err == nil {
		c.Close()
		t.Skip("127.0.0.2 answers here")
	}
	c, err := dialUpstream(context.Background(), d, "tcp", dead, "localhost:"+port)
	if err != nil {
		t.Fatalf("no fallback to the host name: %v", err)
	}
	if got := c.RemoteAddr().String(); got != live.Addr().String() {
		t.Errorf("fell back to %s, want %s", got, live.Addr())
	}
	c.Close()
	// An IP-literal Host names no other address: the failure stands.
	if c, err := dialUpstream(context.Background(), d, "tcp", dead, "127.0.0.1:"+port); err == nil {
		c.Close()
		t.Error("an IP-literal Host was dialled instead of the guest's destination")
	}
}

// #34: in an offline run the proxy never dials out; the request is still
// recorded, and the guest gets a plain 200 page. Online again, it relays.
func TestOfflineRunAnswersHereAndNeverDialsOut(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("real"))
	}))
	defer up.Close()
	rec := &recorder{}
	var offline atomic.Bool
	offline.Store(true)
	addr, _ := startProxyWith(t, rec.sink, func(p *Proxy) { p.AllowPrivate = true; p.Offline = offline.Load })
	get := func() (int, string) {
		c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, addr)
		}}}
		resp, err := c.Post("http://"+up.Listener.Addr().String()+"/gate.php", "text/plain", strings.NewReader("bot-id=42"))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get(); code != 200 || !strings.Contains(body, "It works.") {
		t.Fatalf("offline reply: %d %q", code, body)
	}
	if hits.Load() != 0 {
		t.Fatal("an offline run reached the upstream")
	}
	if e := rec.only(t); e.Body != "bot-id=42" || !strings.HasSuffix(e.Url, "/gate.php") {
		t.Fatalf("offline request not recorded: %+v", e)
	}
	offline.Store(false)
	if _, body := get(); body != "real" || hits.Load() != 1 {
		t.Fatalf("online again: %q, %d upstream hits", body, hits.Load())
	}
}

// One guest per session (session/guest.go): another guest on a shared
// guest network is still relayed, but its requests stay out of the
// running session. The second guest dials from 127.0.0.2 (Linux routes
// all of 127/8 to loopback).
func TestSecondGuestsHTTPIsRelayedButNotRecorded(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("real")) }))
	defer up.Close()
	rec := &recorder{}
	addr, _ := startProxyWith(t, rec.sink, func(p *Proxy) {
		p.AllowPrivate = true
		p.Records = func(c netip.Addr) bool { return c == netip.MustParseAddr("127.0.0.1") }
	})
	get := func(from string) string {
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
		c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return d.DialContext(ctx, n, addr)
		}}}
		resp, err := c.Get("http://" + up.Listener.Addr().String() + "/from-" + from)
		if err != nil {
			t.Skipf("cannot dial from %s here: %v", from, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if got := get("127.0.0.2"); got != "real" {
		t.Fatalf("second guest was not relayed: %q", got)
	}
	if got := get("127.0.0.1"); got != "real" {
		t.Fatalf("session guest: %q", got)
	}
	if e := rec.only(t); !strings.HasSuffix(e.Url, "/from-127.0.0.1") {
		t.Fatalf("recorded %s, want only the session guest's request", e.Url)
	}
}
