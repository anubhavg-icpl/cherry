//go:build linux

package capture

import (
	"errors"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// origDst returns the pre-REDIRECT destination of an intercepted IPv4 conn
// (SO_ORIGINAL_DST). Errors for non-TCP conns or when no NAT entry exists.
func origDst(c net.Conn) (netip.AddrPort, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return netip.AddrPort{}, errors.New("not a TCP conn")
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var ap netip.AddrPort
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		// The kernel fills a 16-byte sockaddr_in; IPv6Mreq (20 bytes) is the
		// conventional oversized buffer for it: [0:2] family (unchecked: SOL_IP only answers for IPv4), [2:4] port (BE), [4:8] addr.
		m, e := unix.GetsockoptIPv6Mreq(int(fd), unix.SOL_IP, unix.SO_ORIGINAL_DST)
		if e != nil {
			gerr = e
			return
		}
		if m.Multiaddr[4] == 0 && m.Multiaddr[5] == 0 && m.Multiaddr[6] == 0 && m.Multiaddr[7] == 0 {
			gerr = errors.New("no NAT entry for this connection") // unredirected conns can report 0.0.0.0:0 instead of an error
			return
		}
		port := uint16(m.Multiaddr[2])<<8 | uint16(m.Multiaddr[3])
		ap = netip.AddrPortFrom(netip.AddrFrom4([4]byte(m.Multiaddr[4:8])), port)
	}); err != nil {
		return netip.AddrPort{}, err
	}
	return ap, gerr
}
