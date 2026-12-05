// Contract: unit tests for the pure rule set and Config validation; they need
// no root and no netlink. Each test is named for the bug it prevents.
package firewall

import (
	"net/netip"
	"strings"
	"testing"
)

func testConfig() Config {
	return Config{Bridge: "cherry0", VMNet: netip.MustParsePrefix("192.168.222.0/24"), WAN: "eth0", GuestPort: 8000, ProxyPort: 8080, DNSPort: 8053}
}

func chainRules(t *testing.T, c Config, name string) []string {
	t.Helper()
	chains, err := Ruleset(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range chains {
		if ch.Name == name {
			var out []string
			for _, r := range ch.Rules {
				out = append(out, r.Text)
			}
			return out
		}
	}
	t.Fatalf("no chain %q", name)
	return nil
}

func indexOf(rules []string, want string) int {
	for i, r := range rules {
		if r == want {
			return i
		}
	}
	return -1
}

// The LAN drops must precede the VMNet accept, or 192.168.222.0/24 -> LAN is allowed.
func TestGuestCannotReachLANRanges(t *testing.T) {
	f := chainRules(t, testConfig(), "forward")
	accept := indexOf(f, `iifname "cherry0" ip saddr 192.168.222.0/24 accept`)
	if accept < 0 {
		t.Fatalf("no VMNet accept in %q", f)
	}
	for _, r := range lanRanges {
		i := indexOf(f, `iifname "cherry0" ip daddr `+r+` drop`)
		if i < 0 || i > accept {
			t.Errorf("LAN range %s drop at %d, accept at %d: %q", r, i, accept, f)
		}
	}
	if f[len(f)-2] != `iifname "cherry0" drop` || f[len(f)-1] != `oifname "cherry0" drop` {
		t.Errorf("default drops missing at end: %q", f)
	}
}

// Only the guest API, the proxy, and libvirt's DHCP/DNS may reach the host.
func TestOnlyGuestAPIProxyAndDHCPDNSOpenOnHost(t *testing.T) {
	in := chainRules(t, testConfig(), "input")
	want := []string{
		`iifname "cherry0" ct state established,related accept`,
		`iifname "cherry0" tcp dport 8000 accept`,
		`iifname "cherry0" tcp dport 8080 accept`,
		`iifname "cherry0" udp dport 8053 accept`,
		`iifname "cherry0" tcp dport 8053 accept`,
		`iifname "cherry0" udp dport 67 accept`,
		`iifname "cherry0" udp dport 53 accept`,
		`iifname "cherry0" tcp dport 53 accept`,
		`iifname "cherry0" drop`,
	}
	if strings.Join(in, "\n") != strings.Join(want, "\n") {
		t.Errorf("input rules:\n%s\nwant:\n%s", strings.Join(in, "\n"), strings.Join(want, "\n"))
	}
}

// HTTP(S) goes to the MITM proxy; DNS (udp and tcp, any resolver) to the
// DNS recorder, or lookups would be invisible (#17).
func TestHTTPAndHTTPSRedirectedToProxyAndDNSToRecorder(t *testing.T) {
	pre := chainRules(t, testConfig(), "prerouting")
	want := []string{
		`iifname "cherry0" tcp dport 80 redirect to :8080`,
		`iifname "cherry0" tcp dport 443 redirect to :8080`,
		`iifname "cherry0" udp dport 53 redirect to :8053`,
		`iifname "cherry0" tcp dport 53 redirect to :8053`,
	}
	if strings.Join(pre, "\n") != strings.Join(want, "\n") {
		t.Errorf("prerouting: %q", pre)
	}
}

func TestMasqueradeOnlyOnWAN(t *testing.T) {
	post := chainRules(t, testConfig(), "postrouting")
	if len(post) != 1 || post[0] != `ip saddr 192.168.222.0/24 oifname "eth0" masquerade` {
		t.Errorf("postrouting: %q", post)
	}
}

func TestRejectsNonPrivateOrHostRouteVMNet(t *testing.T) {
	for _, n := range []string{"8.8.8.0/24", "0.0.0.0/0", "192.168.222.1/32", "192.168.222.0/31", "192.168.0.0/15", "172.32.0.0/16", "192.168.222.7/24", "fd00::/64"} {
		c := testConfig()
		c.VMNet = netip.MustParsePrefix(n)
		if _, err := Ruleset(c); err == nil {
			t.Errorf("VMNet %s accepted", n)
		}
	}
	for _, n := range []string{"192.168.222.0/24", "10.1.0.0/16", "172.16.0.0/12"} {
		c := testConfig()
		c.VMNet = netip.MustParsePrefix(n)
		if _, err := Ruleset(c); err != nil {
			t.Errorf("VMNet %s rejected: %v", n, err)
		}
	}
}

func TestRejectsBadInterfaceNamesAndPorts(t *testing.T) {
	bad := []func(*Config){
		func(c *Config) { c.WAN = "" },
		func(c *Config) { c.WAN = "eth0 -j ACCEPT" },
		func(c *Config) { c.WAN = "averyveryverylongname" },
		func(c *Config) { c.WAN = c.Bridge },
		func(c *Config) { c.GuestPort = 0 },
		func(c *Config) { c.ProxyPort = c.GuestPort },
		func(c *Config) { c.DNSPort = 0 },
		func(c *Config) { c.DNSPort = 53 }, // would redirect DNS onto itself
		func(c *Config) { c.DNSPort = c.ProxyPort },
	}
	for i, mut := range bad {
		c := testConfig()
		mut(&c)
		if _, err := Ruleset(c); err == nil {
			t.Errorf("case %d accepted: %+v", i, c)
		}
	}
}
