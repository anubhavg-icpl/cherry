// Package netguard limits a listener to connections from the VM networks.
//
// Why a filter and not a bind to the bridge address: there is one libvirt
// network per guest OS (config/net.json), Setup can add or change one while
// Cherry runs, and a network may not exist yet when Cherry starts, so there
// is no single address to bind at startup. The guest API (:8000) and the MITM
// proxy (:8080) therefore listen on all addresses and this filter closes every
// connection that is not guest -> host on a VM network (issue #11).
//
// Invariants:
//   - Accept returns the listener's own net.Conn (a *net.TCPConn), never a
//     wrapper: the proxy reads SO_ORIGINAL_DST from it.
//   - A connection is allowed only if its LOCAL address is a VM network's host
//     address AND its REMOTE address is inside that network. Checking the local
//     address alone is not enough: Linux accepts packets for any local address
//     on any interface, so a LAN host could route to 192.168.222.1 via eth0.
package netguard

import (
	"net"
	"net/netip"
	"sync/atomic"
)

// Allowed reports whether a connection from remote to local belongs to one of
// nets. Each prefix carries the host's address on that network unmasked
// (192.168.222.1/24, not 192.168.222.0/24).
func Allowed(nets []netip.Prefix, local, remote netip.Addr) bool {
	local, remote = local.Unmap(), remote.Unmap()
	for _, p := range nets {
		if local == p.Addr() && remote != local && p.Contains(remote) {
			return true
		}
	}
	return false
}

// Listener wraps a TCP listener and silently closes connections that Allowed
// rejects. Nets is called on every accept so networks added at runtime count.
type Listener struct {
	net.Listener
	Nets func() []netip.Prefix
	Logf func(format string, args ...any) // optional; rejections are logged at most maxLogs times

	logged atomic.Int32
}

const maxLogs = 20

func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.allowed(c) {
			return c, nil
		}
		if l.Logf != nil && l.logged.Add(1) <= maxLogs {
			l.Logf("netguard: refused %s -> %s (not from a VM network)", c.RemoteAddr(), c.LocalAddr())
		}
		c.Close()
	}
}

func (l *Listener) allowed(c net.Conn) bool {
	la, ok1 := c.LocalAddr().(*net.TCPAddr)
	ra, ok2 := c.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return false
	}
	return Allowed(l.Nets(), la.AddrPort().Addr(), ra.AddrPort().Addr())
}
