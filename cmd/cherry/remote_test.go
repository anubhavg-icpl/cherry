package main

import (
	"net/netip"
	"testing"

	"github.com/anubhavg-icpl/cherry/internal/capture"
	"github.com/anubhavg-icpl/cherry/internal/netguard"
)

// Remote mode needs all three settings, consistent with each other;
// a half-configured host must fail at start, not run guests unguarded.
func TestRemoteGuestsConfigIsAllOrNothing(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if _, ok, _ := remoteFromEnv(env(nil)); ok {
		t.Fatal("remote mode without CHERRY_REMOTE_IFACE")
	}
	good := map[string]string{"CHERRY_REMOTE_IFACE": "ens6", "CHERRY_REMOTE_NET": "10.77.2.0/24", "CHERRY_REMOTE_HOST_IP": "10.77.2.10"}
	r, ok, err := remoteFromEnv(env(good))
	if !ok || err != nil || r.HostIP("windows") != "10.77.2.10" || guestBridge(r) != "ens6" {
		t.Fatalf("%+v %v %v", r, ok, err)
	}
	// What the guest API's guard and the DNS recorder do with GuestNets: a
	// guest in the subnet reaching the host's address must be let in.
	host, guest := netip.MustParseAddr("10.77.2.10"), netip.MustParseAddr("10.77.2.229")
	if !netguard.Allowed(r.GuestNets(), host, guest) {
		t.Fatalf("netguard refuses a guest with GuestNets %v", r.GuestNets())
	}
	if up, ok := capture.GuestResolver(r.GuestNets)(guest); !ok || up != "10.77.2.10:53" {
		t.Fatalf("DNS upstream %q %v", up, ok)
	}
	for k, v := range map[string]string{"CHERRY_REMOTE_NET": "bogus", "CHERRY_REMOTE_HOST_IP": "10.9.9.9"} {
		bad := map[string]string{}
		for a, b := range good {
			bad[a] = b
		}
		bad[k] = v
		if _, ok, err := remoteFromEnv(env(bad)); !ok || err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
}
