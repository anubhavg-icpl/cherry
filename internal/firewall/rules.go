// Contract: the cherry nftables rule set as a pure function (no netlink, no root).
//
// Ruleset(Config) returns each chain with, per rule, both the nftables
// expression list that apply.go installs AND a one-line nft-syntax Text. Every
// helper below emits the two side by side, so the text unit tests assert on
// cannot drift from what is installed.
//
// Invariants:
//   - Everything lives in ONE table, "inet cherry", so Apply/Remove can
//     replace/delete the whole policy as a unit and never touch libvirt's own
//     tables (libvirt_network etc.).
//   - Same-hook base chains of different tables are ALL traversed; a drop is
//     final but an accept only ends the current chain. So these drops cannot
//     be undone by libvirt's accepts, and our accepts do not override
//     libvirt's drops. See https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains
//   - Port/prefix matching is IPv4 only (guest net is IPv4); IPv6 from the
//     bridge falls through to the final drop rules.
package firewall

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// TableName is the inet-family table that owns every rule we install.
const TableName = "cherry"

// lanRanges are the RFC 1918 blocks the guest must never reach (the host LAN).
var lanRanges = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}

// Rule pairs the installed expressions with their nft-syntax description.
type Rule struct {
	Text  string
	Exprs []expr.Any
}

// Chain is a base chain and its rules, in evaluation order.
type Chain struct {
	Name     string
	Hook     *nftables.ChainHook
	Priority *nftables.ChainPriority
	Type     nftables.ChainType
	Rules    []Rule
}

type match struct {
	text  string
	exprs []expr.Any
}

// Ruleset validates c and builds the chains.
func Ruleset(c Config) ([]Chain, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	br := iif(c.Bridge)
	var lan []Rule
	for _, r := range lanRanges {
		lan = append(lan, mk(drop, br, addr("daddr", 16, netip.MustParsePrefix(r))))
	}
	forward := append(lan,
		mk(accept, br, addr("saddr", 12, c.VMNet)),
		mk(accept, oif(c.Bridge), ctEstablished()),
		mk(drop, br),
		mk(drop, oif(c.Bridge)),
	)
	// DNS to ANY resolver is redirected, not just to dnsmasq: a sample that
	// queries 8.8.8.8 directly must be recorded too (#17).
	redirects := []Rule{
		redirect(br, c.ProxyPort, tcpDport(80)),
		redirect(br, c.ProxyPort, tcpDport(443)),
		redirect(br, c.DNSPort, udpDport(53)),
		redirect(br, c.DNSPort, tcpDport(53)),
	}
	return []Chain{
		{"input", nftables.ChainHookInput, nftables.ChainPriorityFilter, nftables.ChainTypeFilter, []Rule{
			mk(accept, br, ctEstablished()),
			mk(accept, br, tcpDport(c.GuestPort)),
			// REDIRECT runs in prerouting, before input, so the packet is
			// filtered here as dport ProxyPort and must be allowed.
			mk(accept, br, tcpDport(c.ProxyPort)),
			mk(accept, br, udpDport(c.DNSPort)),
			mk(accept, br, tcpDport(c.DNSPort)),
			// libvirt's dnsmasq on the bridge hands out the guest's address and
			// resolves its DNS. The old script dropped these too, which is why
			// guests needed a hand-set static IP to get online.
			mk(accept, br, udpDport(67)),
			mk(accept, br, udpDport(53)),
			mk(accept, br, tcpDport(53)),
			mk(drop, br),
		}},
		{"forward", nftables.ChainHookForward, nftables.ChainPriorityFilter, nftables.ChainTypeFilter, forward},
		{"prerouting", nftables.ChainHookPrerouting, nftables.ChainPriorityNATDest, nftables.ChainTypeNAT, redirects},
		{"postrouting", nftables.ChainHookPostrouting, nftables.ChainPriorityNATSource, nftables.ChainTypeNAT, []Rule{
			mk(masq, addr("saddr", 12, c.VMNet), oif(c.WAN)),
		}},
	}, nil
}

// Describe renders the ruleset as nft-style text, one rule per line.
func Describe(chains []Chain) string {
	var b strings.Builder
	for _, ch := range chains {
		fmt.Fprintf(&b, "chain %s\n", ch.Name)
		for _, r := range ch.Rules {
			fmt.Fprintf(&b, "  %s\n", r.Text)
		}
	}
	return b.String()
}

// === rule builders ===

var (
	accept = match{"accept", []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}}
	drop   = match{"drop", []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}}
	masq   = match{"masquerade", []expr.Any{&expr.Masq{}}}
)

// mk joins matches left to right; the verdict/action goes last.
func mk(action match, ms ...match) Rule {
	var r Rule
	for _, m := range append(ms, action) {
		r.Text += m.text + " "
		r.Exprs = append(r.Exprs, m.exprs...)
	}
	r.Text = strings.TrimSpace(r.Text)
	return r
}

func redirect(br match, to uint16, port match) Rule {
	return mk(match{fmt.Sprintf("redirect to :%d", to), []expr.Any{
		&expr.Immediate{Register: 1, Data: be16(to)},
		&expr.Redir{RegisterProtoMin: 1},
	}}, br, port)
}

func ifname(key expr.MetaKey, kw, name string) match {
	return match{fmt.Sprintf("%s %q", kw, name), []expr.Any{
		&expr.Meta{Key: key, Register: 1},
		// NUL-terminated so "cherry0" cannot match "cherry01".
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte(name + "\x00")},
	}}
}

func iif(name string) match { return ifname(expr.MetaKeyIIFNAME, "iifname", name) }
func oif(name string) match { return ifname(expr.MetaKeyOIFNAME, "oifname", name) }

func tcpDport(p uint16) match { return dport("tcp", unix.IPPROTO_TCP, p) }
func udpDport(p uint16) match { return dport("udp", unix.IPPROTO_UDP, p) }

func dport(name string, proto byte, p uint16) match {
	return match{fmt.Sprintf("%s dport %d", name, p), []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: be16(p)},
	}}
}

// addr matches an IPv4 source (offset 12) or destination (offset 16) prefix.
func addr(kw string, offset uint32, p netip.Prefix) match {
	a := p.Masked().Addr().As4()
	return match{fmt.Sprintf("ip %s %s", kw, p.Masked()), []expr.Any{
		// inet tables see both families; without this the payload offsets
		// would be read from IPv6 packets.
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: 4},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: []byte(maskBytes(p.Bits())), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: a[:]},
	}}
}

func ctEstablished() match {
	bits := binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED)
	return match{"ct state established,related", []expr.Any{
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: bits, Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
	}}
}

func be16(v uint16) []byte { return binaryutil.BigEndian.PutUint16(v) }

func maskBytes(bits int) string {
	var m [4]byte
	for i := range m {
		n := min(max(bits-8*i, 0), 8)
		m[i] = byte(0xff << (8 - n))
	}
	return string(m[:])
}
