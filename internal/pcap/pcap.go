// Package pcap records a run's packets on the VM's interface (#29; not the
// bridge, see vm.Manager.Iface).
//
// The capture is Wireshark's dumpcap, run as a separate process: it is the
// tool distributions already grant packet-capture rights to (the wireshark
// group, file capabilities on /usr/bin/dumpcap), so Cherry itself needs no
// root and no CAP_NET_RAW. It is GPL-2.0 and stays a separate process; do
// not replace it with linked libpcap code without checking that licence.
//
// Invariants:
//   - The agent's own reports (guest <-> host on the guest API port) are
//     left out by the capture filter: they are Cherry's telemetry, not the
//     sample's traffic, and proctree posts would dominate the file.
//   - One guest per session (session/guest.go): with Guest set (a run that
//     named its guest), only that guest's packets are kept. Without it the
//     capture is the whole interface, which with libvirt is the run's one
//     VM (vnetN) but in remote mode is the shared guest-facing NIC: there,
//     other guests' packets are in the PCAP (and Suricata's alerts over
//     it). The guest that claims an unnamed run is learnt only after
//     dumpcap has started, so it cannot be filtered on.
//   - The file is bounded (maxKB): the guest runs malware that can flood.
//   - Stopping sends SIGINT, which makes dumpcap flush and close the file;
//     a SIGKILL would truncate the last block.
package pcap

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// maxKB bounds one run's capture: 512 MiB. dumpcap stops writing there.
const maxKB = 512 * 1024

// Recorder captures on Iface with the dumpcap at Exe.
type Recorder struct {
	Exe       string                // path or name of dumpcap
	Iface     string                // the running VM's host interface (vm.Manager.Iface)
	GuestPort int                   // the agent's API port, left out of the capture
	HostIPs   func() []netip.Prefix // the host's addresses on the VM networks (vm.Manager.GuestNets)
	Guest     netip.Addr            // the run's named guest; zero = every host on Iface
}

// Filter is the capture filter (pcap-filter(7)) leaving out agent <-> host
// traffic on the guest API port and, when guest is valid, every packet
// that is not guest's. Empty when there is nothing to leave out.
func Filter(hosts []netip.Prefix, guestPort int, guest netip.Addr) string {
	var parts []string
	for _, h := range hosts {
		parts = append(parts, fmt.Sprintf("(tcp port %d and host %s)", guestPort, h.Addr()))
	}
	var f []string
	if guest.IsValid() {
		f = append(f, "host "+guest.Unmap().String())
	}
	if len(parts) > 0 {
		f = append(f, "not ("+strings.Join(parts, " or ")+")")
	}
	return strings.Join(f, " and ")
}

// Record writes the interface's packets to path (pcapng) until ctx ends, then
// stops dumpcap cleanly. It returns dumpcap's error, if it failed early.
func (r Recorder) Record(ctx context.Context, path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	args := []string{"-q", "-i", r.Iface, "-w", path, "-a", "filesize:" + strconv.Itoa(maxKB)}
	var hosts []netip.Prefix
	if r.HostIPs != nil {
		hosts = r.HostIPs()
	}
	if f := Filter(hosts, r.GuestPort, r.Guest); f != "" {
		args = append(args, "-f", f)
	}
	cmd := exec.CommandContext(ctx, r.Exe, args...)
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil // stopped by us: dumpcap ran until then, and SIGINT made it close the file
	}
	if err != nil {
		return fmt.Errorf("dumpcap: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
