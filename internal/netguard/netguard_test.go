package netguard

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

var vmnet = []netip.Prefix{netip.MustParsePrefix("192.168.222.1/24")}

func TestOnlyGuestToHostOnAVMNetworkIsAllowed(t *testing.T) {
	a := netip.MustParseAddr
	for _, c := range []struct {
		name          string
		local, remote string
		want          bool
	}{
		{"guest to bridge address", "192.168.222.1", "192.168.222.57", true},
		{"LAN host to the host's LAN address", "10.0.0.5", "10.0.0.9", false},
		{"LAN host routed to the bridge address", "192.168.222.1", "10.0.0.9", false},
		{"guest subnet but to another host address", "10.0.0.5", "192.168.222.57", false},
		{"host to itself on the bridge", "192.168.222.1", "192.168.222.1", false},
		{"loopback", "127.0.0.1", "127.0.0.1", false},
		{"IPv4-mapped guest", "::ffff:192.168.222.1", "::ffff:192.168.222.57", true},
	} {
		if got := Allowed(vmnet, a(c.local), a(c.remote)); got != c.want {
			t.Errorf("%s: Allowed=%v, want %v", c.name, got, c.want)
		}
	}
	if Allowed(nil, a("192.168.222.1"), a("192.168.222.57")) {
		t.Error("no VM networks configured yet must refuse everything")
	}
}

// End to end over real sockets: a refused client sees its connection closed,
// and the listener keeps serving the next (allowed) client.
func TestRefusedConnectionIsClosedAndListenerKeepsServing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var nets atomic.Pointer[[]netip.Prefix]
	nets.Store(&[]netip.Prefix{netip.MustParsePrefix("192.168.222.1/24")})
	g := &Listener{Listener: ln, Nets: func() []netip.Prefix { return *nets.Load() }}
	defer g.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		for {
			c, err := g.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("refused connection was not closed")
	}
	c.Close()

	// Now loopback is the "VM network" and 127.0.0.2 plays the guest.
	nets.Store(&[]netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")})
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}
	c2, err := d.Dial("tcp", ln.Addr().String())
	if err == nil {
		defer c2.Close()
	}
	select {
	case got := <-accepted:
		if _, ok := got.(*net.TCPConn); !ok {
			t.Fatalf("Accept returned %T; the proxy needs the raw *net.TCPConn", got)
		}
		got.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("allowed connection never accepted")
	}
}
