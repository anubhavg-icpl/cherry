// Contract: tests for /proc/net/route parsing; no root needed.
package firewall

import (
	"strings"
	"testing"
)

const procNetRoute = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
wlan0	00000000	0100A8C0	0003	0	0	600	00000000	0	0	0
eth0	00000000	0100A8C0	0003	0	0	100	00000000	0	0	0
dead0	00000000	0100A8C0	0002	0	0	1	00000000	0	0	0
cherry0	00DEA8C0	00000000	0001	0	0	0	00FFFFFF	0	0	0
`

// Picks the lowest-metric UP default; ignores a down route and on-link subnets.
func TestDefaultRouteParsedFromProcNetRoute(t *testing.T) {
	got, err := defaultRouteIface(strings.NewReader(procNetRoute))
	if err != nil || got != "eth0" {
		t.Fatalf("got %q, %v; want eth0", got, err)
	}
}

func TestNoDefaultRouteIsAnError(t *testing.T) {
	hdr := strings.SplitN(procNetRoute, "\n", 2)[0] + "\ncherry0\t00DEA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
	if got, err := defaultRouteIface(strings.NewReader(hdr)); err == nil {
		t.Fatalf("got %q, want error", got)
	}
}
