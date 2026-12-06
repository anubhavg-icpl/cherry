// remote.go: guests that already run elsewhere, e.g. cloud instances.
//
// Set CHERRY_REMOTE_IFACE (the host NIC in the guests' subnet), CHERRY_REMOTE_NET
// (that subnet) and CHERRY_REMOTE_HOST_IP (the host's address in it, which
// the agents are installed with) and Cherry drives no VMs: the agent on a
// guest polls the guest API as usual, and a run only switches the session.
// There is no revert, so each remote guest must be fresh for each run (a
// new cloud instance per sample); isolating it (no route but to the host)
// is the infrastructure's job, and the capture firewall is applied with
// `cherry firewall -bridge $CHERRY_REMOTE_IFACE -net $CHERRY_REMOTE_NET`.
// Other guests may share the subnet: each session is bound to one guest
// address (session/guest.go), the first to poll or the one the run names.
//
// The guest's desktop (#40, #44): with no hypervisor to ask, the guest serves
// it itself (the agent's screen server on Windows, a VNC server on a Linux
// desktop image) on config.ScreenPort, and the host dials it through
// internal/guestscreen, which only ever dials the session's bound guest. The
// Screen tab (web/screen.go) and replay screenshots (Screenshot below) both
// go that way; docs/REMOTE-GUESTS.md has the security group rule.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/guestscreen"
	"github.com/anubhavg-icpl/cherry/internal/session"
)

type remoteGuests struct {
	iface  string
	net    netip.Prefix
	hostIP netip.Addr
	// screen reaches the bound guest's screen server; nil until connectVMs
	// has the session store to give it (remoteFromEnv only reads settings).
	screen *guestscreen.Dialer
}

// screenshotTimeout bounds one grab: dial, authentication and a full frame.
// The screenshot loop runs every few seconds; a guest that does not answer
// must not stack up connections behind itself.
const screenshotTimeout = 15 * time.Second

var _ machines = remoteGuests{}

// remoteFromEnv: ok=false when remote mode is not configured.
func remoteFromEnv(getenv func(string) string) (remoteGuests, bool, error) {
	iface := getenv("CHERRY_REMOTE_IFACE")
	if iface == "" {
		return remoteGuests{}, false, nil
	}
	n, err := netip.ParsePrefix(getenv("CHERRY_REMOTE_NET"))
	if err != nil || !n.Addr().Is4() {
		return remoteGuests{}, true, fmt.Errorf("CHERRY_REMOTE_NET must be the guests' IPv4 subnet: %q", getenv("CHERRY_REMOTE_NET"))
	}
	ip, err := netip.ParseAddr(getenv("CHERRY_REMOTE_HOST_IP"))
	if err != nil || !n.Contains(ip) {
		return remoteGuests{}, true, fmt.Errorf("CHERRY_REMOTE_HOST_IP must be this host's address in %s: %q", n, getenv("CHERRY_REMOTE_HOST_IP"))
	}
	return remoteGuests{iface: iface, net: n.Masked(), hostIP: ip}, true, nil
}

// withScreen gives r the means to reach the bound guest's screen server.
func (r remoteGuests) withScreen(store *session.Store) remoteGuests {
	r.screen = &guestscreen.Dialer{Store: store, Nets: r.GuestNets}
	return r
}

var errRemote = errors.New("remote guests are managed outside Cherry (CHERRY_REMOTE_IFACE)")

func (remoteGuests) Setup(string, string, string) (string, error) { return "", errRemote }
func (remoteGuests) InstallRun(string) error                      { return errRemote }
func (remoteGuests) FinishInstall(string) error                   { return errRemote }
func (remoteGuests) Run(string, bool) error                       { return nil } // the guest is already up; its agent sees the new session
func (remoteGuests) Stop(string) error                            { return nil } // the infrastructure discards the guest
func (r remoteGuests) HostIP(string) string                       { return r.hostIP.String() }
func (remoteGuests) LaunchViewer() error                          { return nil }

// Screenshot is one frame of the running session's guest as a PNG, grabbed
// over RFB (replay needs one every few seconds). The error says why there is
// none (no run, no guest yet, no screen server): the loop logs it.
func (r remoteGuests) Screenshot(string) ([]byte, error) {
	if r.screen == nil {
		return nil, errRemote
	}
	ctx, cancel := context.WithTimeout(context.Background(), screenshotTimeout)
	defer cancel()
	return r.screen.GrabPNG(ctx)
}

// GuestNets follows the VM layer's contract: the HOST's address with the
// guest network's length (vm.Manager: 192.168.222.1/24), not the network
// address. netguard accepts only connections TO that address, and the DNS
// recorder forwards to it; 10.77.2.0/24 made both refuse every guest
// (seen on the AWS lab: "netguard: refused 10.77.2.229 ... not from a VM
// network").
func (r remoteGuests) GuestNets() []netip.Prefix {
	return []netip.Prefix{netip.PrefixFrom(r.hostIP, r.net.Bits())}
}
func (r remoteGuests) Iface(string) (string, error) { return r.iface, nil } // PCAP on the guest-facing NIC
func (remoteGuests) Close() error                   { return nil }

// screenWiring is how the Screen tab and the packet capture treat the guest's
// display in the current mode.
type screenWiring struct {
	vncAddr string              // libvirt: the VM's loopback-only VNC display
	dialer  *guestscreen.Dialer // remote guests: their own screen servers
	port    int                 // the capture leaves this port out; remote only
}

// screenFor picks the display wiring for m. The two modes are exclusive: in
// remote mode the loopback address is "" on purpose, so a VNC server on the
// analyst's own machine at 127.0.0.1:5901 can never be shown as a guest's
// screen (web.Deps.Screen takes precedence over VNCAddr, and this keeps
// VNCAddr empty besides).
func screenFor(m machines) screenWiring {
	if r, ok := m.(remoteGuests); ok {
		return screenWiring{dialer: r.screen, port: config.ScreenPort}
	}
	return screenWiring{vncAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(config.VNCPort))}
}

var getenv = os.Getenv
