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
}

// Filter is the capture filter (pcap-filter(7)) leaving out agent <-> host
// traffic on the guest API port. Empty when there is nothing to leave out.
func Filter(hosts []netip.Prefix, guestPort int) string {
	var parts []string
	for _, h := range hosts {
		parts = append(parts, fmt.Sprintf("(tcp port %d and host %s)", guestPort, h.Addr()))
	}
	if len(parts) == 0 {
		return ""
	}
	return "not (" + strings.Join(parts, " or ") + ")"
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
	if f := Filter(hosts, r.GuestPort); f != "" {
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
