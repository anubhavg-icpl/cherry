// offline.go: the VM layer when libvirt cannot be reached at start.
//
// Cherry still serves the UI, replays and the guest API without libvirt (a
// container on a host without libvirtd, a laptop reviewing old sessions), so
// a failed connect is a warning, not an exit. Every VM action then fails
// with the original connect error, so the analyst sees why in the UI.
// GuestNets is empty: with no VM networks the guest API and proxy refuse
// every connection (netguard).
package main

import (
	"fmt"
	"net/netip"

	"github.com/anubhavg-icpl/cherry/internal/vm"
)

// machines is what run needs from the VM layer (*vm.Manager or offlineVM).
type machines interface {
	Setup(osName, iso, hostIP string) (string, error)
	InstallRun(osName string) error
	FinishInstall(osName string) error
	Run(osName string, offline bool) error
	Stop(osName string) error
	Screenshot(osName string) ([]byte, error)
	HostIP(osName string) string
	LaunchViewer() error
	GuestNets() []netip.Prefix
	Iface(osName string) (string, error)
	Close() error
}

var _ machines = (*vm.Manager)(nil) // the real layer must keep satisfying it

type offlineVM struct{ err error }

func (o offlineVM) fail() error {
	return fmt.Errorf("libvirt is not reachable (%v); start libvirtd and restart Cherry", o.err)
}

func (o offlineVM) Setup(string, string, string) (string, error) { return "", o.fail() }
func (o offlineVM) InstallRun(string) error                      { return o.fail() }
func (o offlineVM) FinishInstall(string) error                   { return o.fail() }
func (o offlineVM) Run(string, bool) error                       { return o.fail() }
func (o offlineVM) Stop(string) error                            { return o.fail() }
func (o offlineVM) Screenshot(string) ([]byte, error)            { return nil, o.fail() }
func (o offlineVM) HostIP(string) string                         { return "" }
func (o offlineVM) LaunchViewer() error                          { return o.fail() }
func (o offlineVM) GuestNets() []netip.Prefix                    { return nil }
func (o offlineVM) Iface(string) (string, error)                 { return "", o.err }
func (o offlineVM) Close() error                                 { return nil }
