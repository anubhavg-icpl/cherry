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
package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
)

type remoteGuests struct {
	iface  string
	net    netip.Prefix
	hostIP netip.Addr
}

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

var errRemote = errors.New("remote guests are managed outside Cherry (CHERRY_REMOTE_IFACE)")

func (remoteGuests) Setup(string, string, string) (string, error) { return "", errRemote }
func (remoteGuests) InstallRun(string) error                      { return errRemote }
func (remoteGuests) FinishInstall(string) error                   { return errRemote }
func (remoteGuests) Run(string, bool) error                       { return nil } // the guest is already up; its agent sees the new session
func (remoteGuests) Stop(string) error                            { return nil } // the infrastructure discards the guest
func (remoteGuests) Screenshot(string) ([]byte, error)            { return nil, errRemote }
func (r remoteGuests) HostIP(string) string                       { return r.hostIP.String() }
func (remoteGuests) LaunchViewer() error                          { return nil }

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

var getenv = os.Getenv
