// dns.go: the guest's DNS, recorded (issue #17).
//
// The firewall redirects every guest DNS packet (udp and tcp dport 53, to any
// resolver) to config.DNSPort. DNSProxy relays each query to the resolver of
// the VM network the client is on (libvirt's dnsmasq on the bridge address)
// and records one "dns" event per query with its answers: the domains a
// sample looks up are visible even when the connection that follows is not
// HTTP, is excluded, or never happens.
//
// Invariants:
//   - Relaying never depends on recording: a sink error or an unparsable
//     answer still returns the resolver's bytes to the guest unchanged.
//   - Only clients Upstream accepts are served (guests on a VM network); the
//     rest get no reply, so the port is not an open resolver.
//   - The guest is hostile: messages are size-bounded, every exchange has a
//     deadline and concurrent UDP exchanges are bounded.
//   - Offline runs (#34): no query leaves the host. Every A lookup is
//     answered with the host's own address on the guest's network (where the
//     firewall's redirects and the VM's filter lead anyway), anything else
//     with an empty success; the event is recorded the same way.
//   - One guest per session (session/guest.go): when Records is set, a
//     query is recorded only if its client is the running session's guest;
//     every guest is still answered.
//   - When the resolver does not answer, the guest gets SERVFAIL rather than
//     silence, so it does not wait out its own long timeout.
package capture

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsMaxMsg      = 65535 // TCP length prefix is 16 bits; UDP with EDNS stays below
	dnsUDPInflight = 256
)

// DNSEvent is the recorded shape (wire contract with internal/analysis dnsCard).
type DNSEvent struct {
	Name     string   `json:"Name"`  // queried name, no trailing dot
	Type     string   `json:"Type"`  // "A", "AAAA", "TXT", ...
	Rcode    string   `json:"Rcode"` // "Success", "NameError", ... or "NoAnswer" when the resolver was silent
	Answers  []string `json:"Answers"`
	Client   string   `json:"Client"`
	Protocol string   `json:"Protocol"` // "udp" | "tcp"
}

type DNSProxy struct {
	// Upstream returns the resolver ("ip:53") for a guest address; false
	// means the client is not a guest and is ignored.
	Upstream func(client netip.Addr) (string, bool)
	Sink     Sink
	Timeout  time.Duration // per exchange; 0 = 4 s
	Logf     func(string, ...any)
	// Offline, when it reports true, makes the recorder answer every query
	// itself (sinkhole) instead of asking Upstream (#34). nil = never.
	Offline func() bool
	// Records reports whether a client's queries belong in the running
	// session (session.Store.Records). nil = every client's.
	Records func(client netip.Addr) bool
}

func (d *DNSProxy) timeout() time.Duration {
	if d.Timeout > 0 {
		return d.Timeout
	}
	return 4 * time.Second
}

func (d *DNSProxy) logf(f string, a ...any) {
	if d.Logf != nil {
		d.Logf(f, a...)
	}
}

// ServeUDP answers queries on pc until ctx ends.
func (d *DNSProxy) ServeUDP(ctx context.Context, pc net.PacketConn) error {
	go func() { <-ctx.Done(); pc.Close() }()
	sem := make(chan struct{}, dnsUDPInflight)
	for {
		buf := make([]byte, dnsMaxMsg)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		client, ok := addrOf(from)
		if !ok {
			continue
		}
		up, ok := d.Upstream(client)
		if !ok {
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			continue // flood: drop, the guest retries
		}
		go func(q []byte) {
			defer func() { <-sem }()
			resp := d.exchange(client, up, q, "udp")
			if resp != nil {
				pc.WriteTo(resp, from)
			}
		}(buf[:n])
	}
}

// ServeTCP answers length-prefixed queries (RFC 7766) until ctx ends. The
// listener should already be restricted to guests (netguard); Upstream is
// still consulted per connection.
func (d *DNSProxy) ServeTCP(ctx context.Context, ln net.Listener) error {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go d.serveConn(c)
	}
}

func (d *DNSProxy) serveConn(c net.Conn) {
	defer c.Close()
	client, ok := addrOf(c.RemoteAddr())
	if !ok {
		return
	}
	up, ok := d.Upstream(client)
	if !ok {
		return
	}
	for {
		c.SetDeadline(time.Now().Add(2 * d.timeout()))
		q, err := readTCPMsg(c)
		if err != nil {
			return
		}
		resp := d.exchange(client, up, q, "tcp")
		if resp == nil || writeTCPMsg(c, resp) != nil {
			return
		}
	}
}

// exchange relays q and records it; nil means "send nothing" (unparsable query).
func (d *DNSProxy) exchange(client netip.Addr, upstream string, q []byte, proto string) []byte {
	var qm dnsmessage.Message
	if err := qm.Unpack(q); err != nil || len(qm.Questions) == 0 {
		return nil // not DNS: no reply, nothing recorded
	}
	var resp []byte
	var err error
	if d.Offline != nil && d.Offline() {
		resp, err = sinkhole(qm, upstream)
	} else {
		resp, err = d.ask(upstream, q, proto)
	}
	ev := DNSEvent{
		Name:     strings.TrimSuffix(qm.Questions[0].Name.String(), "."),
		Type:     strings.TrimPrefix(qm.Questions[0].Type.String(), "Type"),
		Client:   client.String(),
		Protocol: proto,
		Answers:  []string{},
	}
	if err != nil {
		d.logf("dns: %s %s: %v", ev.Name, upstream, err)
		ev.Rcode = "NoAnswer"
		resp = servfail(qm)
	} else {
		var rm dnsmessage.Message
		if rm.Unpack(resp) == nil {
			ev.Rcode = strings.TrimPrefix(rm.RCode.String(), "RCode")
			for _, a := range rm.Answers {
				ev.Answers = append(ev.Answers, answerText(a))
			}
		} else {
			ev.Rcode = "Unparsable"
		}
	}
	if d.Sink != nil && (d.Records == nil || d.Records(client)) {
		if b, err := json.Marshal(ev); err == nil {
			if err := d.Sink("dns", b); err != nil {
				d.logf("dns: record: %v", err)
			}
		}
	}
	return resp
}

func (d *DNSProxy) ask(upstream string, q []byte, proto string) ([]byte, error) {
	c, err := net.DialTimeout(proto, upstream, d.timeout())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(d.timeout()))
	if proto == "tcp" {
		if err := writeTCPMsg(c, q); err != nil {
			return nil, err
		}
		return readTCPMsg(c)
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, dnsMaxMsg)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// sinkhole answers q for an offline run: an A query gets the host's address
// from upstream ("host:53", the guest network's resolver), anything else an
// empty NOERROR, which clients take as "no such record" and move on.
func sinkhole(q dnsmessage.Message, upstream string) ([]byte, error) {
	ap, err := netip.ParseAddrPort(upstream)
	if err != nil {
		return nil, err
	}
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: q.ID, Response: true, Authoritative: true, RecursionDesired: q.RecursionDesired, RecursionAvailable: true},
		Questions: q.Questions,
	}
	if qq := q.Questions[0]; qq.Type == dnsmessage.TypeA && ap.Addr().Is4() {
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: qq.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: ap.Addr().As4()},
		}}
	}
	return m.Pack()
}

// servfail answers q with SERVFAIL, keeping its id and question.
func servfail(q dnsmessage.Message) []byte {
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: q.RecursionDesired, RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure},
		Questions: q.Questions,
	}
	b, _ := m.Pack()
	return b
}

func answerText(r dnsmessage.Resource) string {
	switch b := r.Body.(type) {
	case *dnsmessage.AResource:
		return netip.AddrFrom4(b.A).String()
	case *dnsmessage.AAAAResource:
		return netip.AddrFrom16(b.AAAA).String()
	case *dnsmessage.CNAMEResource:
		return "CNAME " + strings.TrimSuffix(b.CNAME.String(), ".")
	case *dnsmessage.MXResource:
		return "MX " + strings.TrimSuffix(b.MX.String(), ".")
	case *dnsmessage.NSResource:
		return "NS " + strings.TrimSuffix(b.NS.String(), ".")
	case *dnsmessage.PTRResource:
		return "PTR " + strings.TrimSuffix(b.PTR.String(), ".")
	case *dnsmessage.TXTResource:
		return "TXT " + strings.Join(b.TXT, " ")
	default:
		return strings.TrimPrefix(r.Header.Type.String(), "Type")
	}
}

func readTCPMsg(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(l[:])
	if n == 0 {
		return nil, errors.New("dns: empty tcp message")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeTCPMsg(w io.Writer, m []byte) error {
	if len(m) > dnsMaxMsg {
		return errors.New("dns: message too large")
	}
	b := make([]byte, 2+len(m))
	binary.BigEndian.PutUint16(b, uint16(len(m)))
	copy(b[2:], m)
	_, err := w.Write(b)
	return err
}

func addrOf(a net.Addr) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// GuestResolver is the production Upstream: the resolver of the VM network
// a client is on is the host's address on that network (dnsmasq), port 53.
func GuestResolver(nets func() []netip.Prefix) func(netip.Addr) (string, bool) {
	return func(client netip.Addr) (string, bool) {
		for _, p := range nets() {
			if client != p.Addr() && p.Contains(client) {
				return netip.AddrPortFrom(p.Addr(), 53).String(), true
			}
		}
		return "", false
	}
}
