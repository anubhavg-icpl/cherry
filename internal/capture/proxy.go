// Contract: host-side transparent HTTP(S) MITM proxy for the sandbox guest.
//
// Traffic arrives via the nftables redirect of guest tcp/80 and tcp/443 (internal/firewall).
// First byte 0x16 = TLS handshake, otherwise plain HTTP. The real destination
// comes from SO_ORIGINAL_DST; when that is unavailable (tests, non-Linux) the
// Host header / SNI is used instead.
//
// Invariants:
//   - A sink failure NEVER affects the proxied request: capture is best-effort,
//     the guest must see the real upstream behaviour.
//   - The guest is hostile. Every phase has a deadline, header size and
//     concurrent connections are bounded, and upstream dials refuse
//     loopback/private/link-local addresses: REDIRECTed traffic originates on
//     the host and would otherwise bypass the FORWARD drop rules for the LAN.
//   - The guest's client cannot fall back by itself: the redirect completed its
//     TCP handshake, so a dead destination reaches it as a 502, not as the
//     connect failure that makes curl or a browser try the name's next address.
//     The proxy does that fallback for it (dialUpstream).
//   - Offline runs (#34): when Offline reports true, nothing is dialled; every
//     request is recorded as usual and answered here with a small HTML page
//     (offlineReply), so the sample sees a working internet that goes nowhere.
//   - One guest per session (session/guest.go): when Records is set, a
//     request is recorded only if its client (the guest; REDIRECT keeps the
//     source address) is the running session's guest. Others are still
//     relayed, just kept out of the session.
//   - Upstream TLS is NOT verified: the goal is to observe what the malware
//     sends, including to self-signed C2 hosts, and to relay whatever answers.
package capture

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Sink receives one captured event; session.Store.Append satisfies it.
type Sink func(typ string, data []byte) error

const (
	maxBody        = 64 << 10
	maxConns       = 256
	maxHeaderBytes = 64 << 10
	peekTimeout    = 10 * time.Second
	dialTimeout    = 10 * time.Second
)

// Proxy is the transparent capture proxy.
type Proxy struct {
	ca   *CA
	sink Sink

	// AllowPrivate disables the private-address dial guard. TESTS ONLY (their
	// upstreams live on 127.0.0.1): in production it would let the guest reach
	// host loopback and LAN, because REDIRECTed traffic skips the FORWARD drops.
	AllowPrivate bool

	// Offline, when it reports true, answers every request here instead of
	// relaying it (#34). Read per connection. nil = never.
	Offline func() bool

	// Records reports whether a client's requests belong in the running
	// session (session.Store.Records). nil = every client's.
	Records func(client netip.Addr) bool
}

func NewProxy(ca *CA, sink Sink) *Proxy { return &Proxy{ca: ca, sink: sink} }

// Serve accepts connections on ln until ctx is cancelled, then closes ln and
// waits for in-flight connections to be torn down.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		live = map[net.Conn]struct{}{}
		sem  = make(chan struct{}, maxConns)
	)
	go func() { // unblock Accept and kill live conns on shutdown
		<-ctx.Done()
		ln.Close()
		mu.Lock()
		for c := range live {
			c.Close()
		}
		mu.Unlock()
	}()
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			c.Close() // shed load rather than let a flood exhaust fds
			continue
		}
		// Checked under mu, which the shutdown sweep above also holds: a conn
		// accepted after the sweep ran would otherwise never be closed, and
		// a silent client would then hang wg.Wait (and the host's exit).
		mu.Lock()
		if ctx.Err() != nil {
			mu.Unlock()
			c.Close()
			<-sem
			return nil
		}
		live[c] = struct{}{}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() { mu.Lock(); delete(live, c); mu.Unlock() }()
			p.handle(c)
		}()
	}
}

// peekConn replays bytes buffered by the protocol sniff.
type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (p *Proxy) handle(raw net.Conn) {
	defer raw.Close()
	dst, dstErr := origDst(raw) // must run on the raw *net.TCPConn, before wrapping
	if la, ok := raw.LocalAddr().(*net.TCPAddr); ok && dstErr == nil && dst.Compare(la.AddrPort()) == 0 {
		// Linux answers with the socket's own address for a conn that was NOT
		// redirected (e.g. the guest dialled :8080 directly). Trusting it would make
		// the proxy dial itself, so treat it as "no NAT info" and follow Host.
		dstErr = errors.New("connection was not redirected")
	}

	raw.SetDeadline(time.Now().Add(peekTimeout))
	br := bufio.NewReaderSize(raw, 4096)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	var conn net.Conn = &peekConn{Conn: raw, r: br}

	isTLS := first[0] == 0x16
	sni := ""
	if isTLS {
		tc := tls.Server(conn, &tls.Config{
			MinVersion: tls.VersionTLS10, // malware and old guests: capture beats strictness
			GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				sni = strings.ToLower(h.ServerName)
				name := sni
				if name == "" || len(name) > 253 {
					if dstErr != nil {
						return nil, errors.New("no SNI and no original destination")
					}
					name = dst.Addr().String()
				}
				return p.ca.leaf(name)
			},
		})
		if err := tc.Handshake(); err != nil {
			return
		}
		conn = tc
	}
	raw.SetDeadline(time.Time{}) // http.Server applies its own per-request deadlines

	scheme, defPort := "http", "80"
	if isTLS {
		scheme, defPort = "https", "443"
	}
	var fixed string // upstream address pinned by SO_ORIGINAL_DST, "" = follow Host
	if dstErr == nil {
		fixed = dst.String()
	}

	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialUpstream(ctx, p.dialer(), network, fixed, addr)
		},
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true, ServerName: sni}, //nolint:gosec // see contract
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    true, // relay bytes untouched
	}
	defer tr.CloseIdleConnections()

	rp := &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			host := pr.In.Host
			if host == "" && fixed != "" {
				host = fixed
			}
			if _, _, err := net.SplitHostPort(host); err != nil {
				host = net.JoinHostPort(strings.Trim(host, "[]"), defPort)
			}
			pr.Out.URL.Scheme, pr.Out.URL.Host = scheme, host
			pr.Out.Host = pr.In.Host
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) },
	}

	var next http.Handler = rp
	if p.Offline != nil && p.Offline() {
		next = offlineReply
	}
	srv := &http.Server{
		Handler:           p.capture(next, scheme),
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          nil,
	}
	srv.Serve(newOneConnListener(conn))
}

// dialUpstream dials the address the guest dialled (fixed, from
// SO_ORIGINAL_DST) or, without one, addr (the request's Host). When the
// fixed address does not answer and the request names a host, it dials that
// name on the same port, which tries each of its addresses: what the guest's
// client would have done had it seen the failed connect (a multi-homed CDN
// with one unreachable address otherwise fails every run that picks it).
// The dialer's private-address guard runs on every address tried.
func dialUpstream(ctx context.Context, d *net.Dialer, network, fixed, addr string) (net.Conn, error) {
	if fixed == "" {
		return d.DialContext(ctx, network, addr)
	}
	c, err := d.DialContext(ctx, network, fixed)
	if err == nil || ctx.Err() != nil {
		return c, err
	}
	name, _, _ := net.SplitHostPort(addr)
	_, port, _ := net.SplitHostPort(fixed)
	if name == "" || port == "" {
		return nil, err
	}
	if _, perr := netip.ParseAddr(name); perr == nil {
		return nil, err // an IP literal names no other address
	}
	if c, ferr := d.DialContext(ctx, network, net.JoinHostPort(name, port)); ferr == nil {
		return c, nil
	}
	return nil, err
}

// offlineReply is what every HTTP(S) request gets in an offline run: 200 and
// a page of no particular server, like a fake-internet simulator (INetSim,
// FakeNet-NG), so a sample proceeds to its next step instead of retrying.
var offlineReply = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, io.LimitReader(r.Body, 8<<20)) // let an upload finish, bounded
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, "<!doctype html><html><head><title>Welcome</title></head><body><p>It works.</p></body></html>\n")
})

func (p *Proxy) dialer() *net.Dialer {
	d := &net.Dialer{Timeout: dialTimeout}
	if !p.AllowPrivate {
		// Control runs after DNS resolution, so it also defeats rebinding tricks.
		d.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			a := ap.Addr().Unmap()
			if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
				a.IsMulticast() || a.IsUnspecified() {
				return fmt.Errorf("capture: refusing upstream %s", a)
			}
			return nil
		}
	}
	return d
}

// capture records the request, then hands it to the reverse proxy.
func (p *Proxy) capture(next http.Handler, scheme string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read only the capped prefix, then splice it back so the upstream still
		// receives the complete body even when it is larger than the cap.
		prefix, _ := io.ReadAll(io.LimitReader(r.Body, maxBody))
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(strings.NewReader(string(prefix)), r.Body), r.Body}

		hdr := make(map[string]string, len(r.Header)+1)
		for k, v := range r.Header {
			hdr[k] = strings.Join(v, ", ")
		}
		if _, ok := hdr["Host"]; !ok && r.Host != "" {
			hdr["Host"] = r.Host
		}
		u := url.URL{Scheme: scheme, Host: r.Host, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
		ev, err := json.Marshal(struct {
			Url     string
			Method  string
			Headers map[string]string
			Body    string
		}{u.String(), r.Method, hdr, strings.ToValidUTF8(string(prefix), "")})
		if err == nil && p.sink != nil && p.records(r.RemoteAddr) {
			_ = p.sink("httpdump", ev) // best-effort by contract
		}
		next.ServeHTTP(w, r)
	})
}

func (p *Proxy) records(remote string) bool {
	if p.Records == nil {
		return true
	}
	ap, err := netip.ParseAddrPort(remote)
	return err == nil && p.Records(ap.Addr().Unmap())
}

// oneConnListener lets http.Server serve exactly one pre-accepted conn and
// return once it closes.
type oneConnListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

type notifyConn struct {
	net.Conn
	l *oneConnListener
}

func (c *notifyConn) Close() error { c.l.once.Do(func() { close(c.l.done) }); return c.Conn.Close() }

func newOneConnListener(c net.Conn) *oneConnListener {
	l := &oneConnListener{ch: make(chan net.Conn, 1), done: make(chan struct{})}
	l.ch <- &notifyConn{c, l}
	return l
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *oneConnListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *oneConnListener) Addr() net.Addr { return &net.TCPAddr{} }
