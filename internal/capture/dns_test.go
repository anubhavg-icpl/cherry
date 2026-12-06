package capture

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeResolver answers every A query with 203.0.113.7 and a CNAME, over UDP
// and TCP on the same port, like dnsmasq on the bridge.
func fakeResolver(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	answer := func(q []byte) []byte {
		var m dnsmessage.Message
		if m.Unpack(q) != nil {
			return nil
		}
		r := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true}, Questions: m.Questions}
		name := m.Questions[0].Name
		cn := dnsmessage.MustNewName("cdn.example.")
		r.Answers = []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: cn}},
			{Header: dnsmessage.ResourceHeader{Name: cn, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 7}}},
		}
		b, _ := r.Pack()
		return b
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(answer(buf[:n]), from)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				q, err := readTCPMsg(c)
				if err == nil {
					writeTCPMsg(c, answer(q))
				}
			}()
		}
	}()
	return pc.LocalAddr().String()
}

type dnsRecorder struct {
	mu  sync.Mutex
	evs []DNSEvent
}

func (r *dnsRecorder) sink(typ string, b []byte) error {
	var e DNSEvent
	json.Unmarshal(b, &e)
	r.mu.Lock()
	r.evs = append(r.evs, e)
	r.mu.Unlock()
	return nil
}

func (r *dnsRecorder) all() []DNSEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]DNSEvent(nil), r.evs...)
}

func query(name string, id uint16) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, _ := m.Pack()
	return b
}

func startDNS(t *testing.T, d *DNSProxy) (udp, tcp string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go d.ServeUDP(ctx, pc)
	go d.ServeTCP(ctx, ln)
	return pc.LocalAddr().String(), ln.Addr().String()
}

func allowAll(up string) func(netip.Addr) (string, bool) {
	return func(netip.Addr) (string, bool) { return up, true }
}

func respOf(t *testing.T, b []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		t.Fatalf("reply does not parse: %v", err)
	}
	return m
}

// #17: a lookup over UDP and over TCP is answered unchanged AND recorded
// with the name, type, rcode and every answer (CNAME chain included).
func TestDNSQueriesAreRelayedAndRecordedOverUDPAndTCP(t *testing.T) {
	rec := &dnsRecorder{}
	udp, tcp := startDNS(t, &DNSProxy{Upstream: allowAll(fakeResolver(t)), Sink: rec.sink})

	c, _ := net.Dial("udp", udp)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write(query("c2.evil.test.", 0x1234))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if m := respOf(t, buf[:n]); m.ID != 0x1234 || len(m.Answers) != 2 {
		t.Fatalf("udp reply: %+v", m.Header)
	}

	tc, _ := net.Dial("tcp", tcp)
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(3 * time.Second))
	writeTCPMsg(tc, query("exfil.evil.test.", 7))
	b, err := readTCPMsg(tc)
	if err != nil || respOf(t, b).ID != 7 {
		t.Fatalf("tcp reply: %v", err)
	}

	evs := rec.all()
	if len(evs) != 2 {
		t.Fatalf("recorded %d events: %+v", len(evs), evs)
	}
	want := DNSEvent{Name: "c2.evil.test", Type: "A", Rcode: "Success", Answers: []string{"CNAME cdn.example", "203.0.113.7"}, Client: "127.0.0.1", Protocol: "udp"}
	got := evs[0]
	if got.Protocol == "tcp" {
		got = evs[1]
	}
	if got.Name != want.Name || got.Type != want.Type || got.Rcode != want.Rcode || len(got.Answers) != 2 ||
		got.Answers[0] != want.Answers[0] || got.Answers[1] != want.Answers[1] || got.Client != want.Client {
		t.Fatalf("event %+v, want %+v", got, want)
	}
}

// Anyone who is not a guest on a VM network gets no answer: otherwise the
// port is an open resolver on every interface.
func TestNonGuestClientsAreNotServed(t *testing.T) {
	rec := &dnsRecorder{}
	udp, _ := startDNS(t, &DNSProxy{Upstream: func(netip.Addr) (string, bool) { return "", false }, Sink: rec.sink})
	c, _ := net.Dial("udp", udp)
	defer c.Close()
	c.SetDeadline(time.Now().Add(300 * time.Millisecond))
	c.Write(query("x.test.", 1))
	if _, err := c.Read(make([]byte, 512)); err == nil {
		t.Fatal("non-guest got an answer")
	}
	if len(rec.all()) != 0 {
		t.Fatal("non-guest query recorded")
	}
}

// A silent resolver must not leave the guest hanging: it gets SERVFAIL with
// its own id, and the lookup is still recorded.
func TestSilentResolverYieldsServfailAndIsRecorded(t *testing.T) {
	dead, _ := net.ListenPacket("udp", "127.0.0.1:0") // never answers
	defer dead.Close()
	rec := &dnsRecorder{}
	udp, _ := startDNS(t, &DNSProxy{Upstream: allowAll(dead.LocalAddr().String()), Sink: rec.sink, Timeout: 150 * time.Millisecond})
	c, _ := net.Dial("udp", udp)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write(query("slow.test.", 99))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if m := respOf(t, buf[:n]); m.ID != 99 || m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("reply %+v", m.Header)
	}
	if evs := rec.all(); len(evs) != 1 || evs[0].Rcode != "NoAnswer" || evs[0].Name != "slow.test" {
		t.Fatalf("events %+v", evs)
	}
}

// Garbage on the DNS port is neither answered nor recorded.
func TestNonDNSPacketsAreIgnored(t *testing.T) {
	rec := &dnsRecorder{}
	udp, _ := startDNS(t, &DNSProxy{Upstream: allowAll(fakeResolver(t)), Sink: rec.sink})
	c, _ := net.Dial("udp", udp)
	defer c.Close()
	c.SetDeadline(time.Now().Add(300 * time.Millisecond))
	c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	if _, err := c.Read(make([]byte, 512)); err == nil {
		t.Fatal("answered garbage")
	}
	if len(rec.all()) != 0 {
		t.Fatal("garbage recorded")
	}
}

// The guest's resolver is the host address on ITS network; the host itself
// and addresses outside every VM network are not guests.
func TestGuestResolverPicksTheClientsNetwork(t *testing.T) {
	nets := func() []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix("192.168.222.1/24"), netip.MustParsePrefix("192.168.223.1/24")}
	}
	r := GuestResolver(nets)
	for client, want := range map[string]string{
		"192.168.222.37": "192.168.222.1:53",
		"192.168.223.9":  "192.168.223.1:53",
		"192.168.222.1":  "",
		"10.0.0.5":       "",
	} {
		got, ok := r(netip.MustParseAddr(client))
		if got != want || ok != (want != "") {
			t.Errorf("%s -> %q %v, want %q", client, got, ok, want)
		}
	}
}

// #34: offline, every A lookup is answered with the host's address on the
// guest's network and recorded, and the resolver is never asked (it is a
// dead port here: asking it would give NoAnswer/SERVFAIL).
func TestOfflineRunSinkholesLookupsToTheHost(t *testing.T) {
	rec := &dnsRecorder{}
	udp, _ := startDNS(t, &DNSProxy{Upstream: allowAll("127.0.0.1:9"), Sink: rec.sink, Timeout: 300 * time.Millisecond,
		Offline: func() bool { return true }})
	c, _ := net.Dial("udp", udp)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write(query("c2.evil.test.", 0x4242))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := respOf(t, buf[:n])
	if m.ID != 0x4242 || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 {
		t.Fatalf("reply: %+v %d answers", m.Header, len(m.Answers))
	}
	if a, ok := m.Answers[0].Body.(*dnsmessage.AResource); !ok || netip.AddrFrom4(a.A).String() != "127.0.0.1" {
		t.Fatalf("answer %+v, want the host 127.0.0.1", m.Answers[0].Body)
	}
	if evs := rec.all(); len(evs) != 1 || evs[0].Rcode != "Success" || len(evs[0].Answers) != 1 || evs[0].Answers[0] != "127.0.0.1" {
		t.Fatalf("recorded %+v", evs)
	}
}

// One guest per session (session/guest.go): another guest's lookups are
// answered but not recorded into the running session. The second guest
// sends from 127.0.0.2 (Linux routes all of 127/8 to loopback).
func TestSecondGuestsLookupsAreAnsweredButNotRecorded(t *testing.T) {
	rec := &dnsRecorder{}
	udp, _ := startDNS(t, &DNSProxy{Upstream: allowAll(fakeResolver(t)), Sink: rec.sink,
		Records: func(c netip.Addr) bool { return c == netip.MustParseAddr("127.0.0.1") }})
	ask := func(from, name string) {
		c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(from)}, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(udp)))
		if err != nil {
			t.Skipf("cannot send from %s here: %v", from, err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		c.Write(query(name, 7))
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		if err != nil || len(respOf(t, buf[:n]).Answers) == 0 {
			t.Fatalf("%s got no answer: %v", from, err)
		}
	}
	ask("127.0.0.2", "other.test.")
	ask("127.0.0.1", "mine.test.")
	if evs := rec.all(); len(evs) != 1 || evs[0].Name != "mine.test" {
		t.Fatalf("recorded %+v, want only the session guest's lookup", evs)
	}
}
