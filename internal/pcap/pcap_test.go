package pcap

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFilterLeavesOutOnlyAgentTraffic(t *testing.T) {
	if f := Filter(nil, 8000, netip.Addr{}); f != "" {
		t.Errorf("no hosts: %q", f)
	}
	got := Filter([]netip.Prefix{netip.MustParsePrefix("192.168.222.1/24"), netip.MustParsePrefix("192.168.223.1/24")}, 8000, netip.Addr{})
	want := "not ((tcp port 8000 and host 192.168.222.1) or (tcp port 8000 and host 192.168.223.1))"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// Remote mode: the host's own connections to the guest's screen server are
// Cherry's, not the sample's. Left in, desktop frames (megabytes a second)
// fill the capture's size bound and feed Suricata a flood that is not the
// sample's. Only the host's address is matched: the sample's own traffic to
// other hosts on that port stays in.
func TestScreenServerTrafficIsLeftOutOfTheCapture(t *testing.T) {
	hosts := []netip.Prefix{netip.MustParsePrefix("10.77.2.1/24")}
	got := Filter(hosts, 8000, netip.MustParseAddr("10.77.2.10"), 5900)
	want := "host 10.77.2.10 and not ((tcp port 8000 and host 10.77.2.1) or (tcp port 5900 and host 10.77.2.1))"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if got := Filter(hosts, 8000, netip.Addr{}); got != "not ((tcp port 8000 and host 10.77.2.1))" {
		t.Errorf("without a screen port the filter changed: %q", got)
	}
	// What Record hands to dumpcap, from a Recorder as cmd/cherry builds it
	// for remote guests and for libvirt.
	rec := Recorder{GuestPort: 8000, HostIPs: func() []netip.Prefix { return hosts }, Guest: netip.MustParseAddr("10.77.2.10"), ScreenPort: 5900}
	if got := rec.filter(); got != want {
		t.Errorf("Recorder.filter() = %q\nwant %q", got, want)
	}
	rec.ScreenPort = 0
	if got := rec.filter(); strings.Contains(got, "5900") {
		t.Errorf("a libvirt Recorder leaves out port 5900: %q", got)
	}
}

// Remote mode: the capture interface is the shared guest NIC, so a run
// that names its guest must not record the other guests on it.
func TestSecondGuestIsLeftOutOfANamedGuestsCapture(t *testing.T) {
	got := Filter([]netip.Prefix{netip.MustParsePrefix("10.77.2.1/24")}, 8000, netip.MustParseAddr("10.77.2.10"))
	want := "host 10.77.2.10 and not ((tcp port 8000 and host 10.77.2.1))"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if got := Filter(nil, 8000, netip.MustParseAddr("10.77.2.10")); got != "host 10.77.2.10" {
		t.Errorf("guest only: %q", got)
	}
}

// The real dumpcap on loopback: the sample's bytes are in the file, the
// agent's are not, and the file is complete pcapng after the stop.
func TestRecordCapturesSampleTrafficNotAgentTraffic(t *testing.T) {
	exe, err := exec.LookPath("dumpcap")
	if err != nil {
		t.Skip("no dumpcap")
	}
	if out, err := exec.Command(exe, "-D").CombinedOutput(); err != nil || !bytes.Contains(out, []byte("lo")) {
		t.Skipf("dumpcap cannot list interfaces here (needs the wireshark group): %v %s", err, out)
	}
	listen := func() (net.Listener, int) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { b := make([]byte, 64); c.Read(b); c.Close() }()
			}
		}()
		return ln, ln.Addr().(*net.TCPAddr).Port
	}
	c2, c2Port := listen()
	defer c2.Close()
	agentAPI, agentPort := listen()
	defer agentAPI.Close()

	path := filepath.Join(t.TempDir(), "run.pcapng")
	r := Recorder{Exe: exe, Iface: "lo", GuestPort: agentPort,
		HostIPs: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")} }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Record(ctx, path) }()
	// dumpcap needs a moment to open the interface; send until it is seen.
	send := func(port int, msg string) {
		if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
			c.Write([]byte(msg))
			c.Close()
		}
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		send(c2Port, "SAMPLE-BEACON-29")
		send(agentPort, "AGENT-REPORT-29")
		b, _ := os.ReadFile(path)
		if bytes.Contains(b, []byte("SAMPLE-BEACON-29")) || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 4 || !bytes.Equal(b[:4], []byte{0x0a, 0x0d, 0x0d, 0x0a}) {
		t.Fatalf("not pcapng: % x", b[:min(len(b), 8)])
	}
	if !bytes.Contains(b, []byte("SAMPLE-BEACON-29")) {
		t.Error("the sample's traffic is not in the capture")
	}
	if bytes.Contains(b, []byte("AGENT-REPORT-29")) {
		t.Error("the agent's reports were captured")
	}
}
