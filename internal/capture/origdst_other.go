//go:build !linux

package capture

import (
	"errors"
	"net"
	"net/netip"
)

// origDst is Linux-only (netfilter REDIRECT); elsewhere the proxy falls back to Host/SNI.
func origDst(net.Conn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("SO_ORIGINAL_DST unsupported on this OS")
}
