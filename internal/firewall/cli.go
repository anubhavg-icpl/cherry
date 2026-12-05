// Contract: Config validation and the `cherry firewall` CLI (run with sudo).
// Talks netlink directly; no shell and no nft/iptables binaries are needed.
//
// Invariants:
//   - VMNet must be a masked private IPv4 prefix, /8../30: the guest net is
//     the only source we forward/masquerade, so a public or host-route value
//     would either open the sandbox to arbitrary sources or match nothing.
//   - Interface names are held to what the kernel allows (<16 bytes, no
//     '/', ':' or whitespace) since they go into fixed-width netlink compares.
package firewall

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/anubhavg-icpl/cherry/internal/config"
)

// Config is the input to Ruleset/Apply.
type Config struct {
	Bridge               string // libvirt bridge facing the guest
	VMNet                netip.Prefix
	WAN                  string // egress interface for masquerade
	GuestPort, ProxyPort uint16
	DNSPort              uint16 // DNS recorder (capture.DNSProxy); guest udp/tcp 53 is redirected here
}

func (c Config) validate() error {
	for _, n := range []struct{ what, v string }{{"bridge", c.Bridge}, {"wan", c.WAN}} {
		if err := checkIfName(n.v); err != nil {
			return fmt.Errorf("%s interface: %w", n.what, err)
		}
	}
	if c.Bridge == c.WAN {
		return errors.New("wan interface must differ from the guest bridge")
	}
	p := c.VMNet
	if !p.IsValid() || !p.Addr().Is4() {
		return fmt.Errorf("vm network %v: must be an IPv4 prefix", p)
	}
	switch {
	case p.Masked() != p:
		return fmt.Errorf("vm network %v: host bits set, did you mean %v?", p, p.Masked())
	case !p.Addr().IsPrivate() || !lastAddr(p).IsPrivate():
		return fmt.Errorf("vm network %v: must lie inside 10/8, 172.16/12 or 192.168/16", p)
	case p.Bits() < 8 || p.Bits() > 30:
		return fmt.Errorf("vm network %v: prefix length must be 8..30", p)
	}
	if c.GuestPort == 0 || c.ProxyPort == 0 || c.DNSPort == 0 ||
		c.GuestPort == c.ProxyPort || c.DNSPort == c.GuestPort || c.DNSPort == c.ProxyPort || c.DNSPort == 53 {
		return errors.New("guest, proxy and DNS ports must be non-zero, distinct, and the DNS port not 53")
	}
	return nil
}

func checkIfName(n string) error {
	if n == "" || len(n) >= 16 || n == "." || n == ".." || strings.ContainsAny(n, "/: \t\n") {
		return fmt.Errorf("invalid name %q", n)
	}
	return nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	for i := range a {
		n := min(max(p.Bits()-8*i, 0), 8)
		a[i] |= byte(0xff) >> n
	}
	return netip.AddrFrom4(a)
}

// defaultRouteIface returns the interface of the lowest-metric default route
// in /proc/net/route format (IPv4).
func defaultRouteIface(r io.Reader) (string, error) {
	const rtfUp = 0x1
	var best string
	bestMetric := -1
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&rtfUp == 0 {
			continue
		}
		m, err := strconv.Atoi(f[6])
		if err != nil {
			continue
		}
		if bestMetric < 0 || m < bestMetric {
			best, bestMetric = f[0], m
		}
	}
	if best == "" {
		return "", errors.New("no default route found; pass -wan")
	}
	return best, sc.Err()
}

func detectWAN() (string, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", err
	}
	defer f.Close()
	return defaultRouteIface(f)
}

// Run implements `firewall [-wan IF] [-net CIDR] [-remove]`.
func Run(args []string) error {
	fs := flag.NewFlagSet("firewall", flag.ContinueOnError)
	wan := fs.String("wan", "", "WAN interface (default: from the default route)")
	net := fs.String("net", "192.168.222.0/24", "guest network (private IPv4 CIDR)")
	remove := fs.Bool("remove", false, "delete the cherry firewall table and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *remove {
		if err := Remove(); err != nil {
			return err
		}
		fmt.Println("removed nftables table inet", TableName)
		return nil
	}
	prefix, err := netip.ParsePrefix(*net)
	if err != nil {
		return fmt.Errorf("-net: %w", err)
	}
	if *wan == "" {
		if *wan, err = detectWAN(); err != nil {
			return err
		}
	}
	c := Config{Bridge: config.Bridge, VMNet: prefix, WAN: *wan, GuestPort: config.GuestPort, ProxyPort: config.ProxyPort, DNSPort: config.DNSPort}
	chains, err := Ruleset(c) // validate before touching the kernel
	if err != nil {
		return err
	}
	if err := EnableForwarding(); err != nil {
		return err
	}
	if err := Apply(c); err != nil {
		return err
	}
	fmt.Printf("applied table inet %s (bridge %s, net %s, wan %s)\n%s", TableName, c.Bridge, c.VMNet, c.WAN, Describe(chains))
	return nil
}
