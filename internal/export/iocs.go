// Package export turns a session into threat-intel formats SOC tools
// import (#35): a STIX 2.1 bundle (stix.go) and a MISP event (misp.go).
//
// Both are written as plain JSON here, not through a STIX library: the
// formats are small and stable, and it keeps a third-party dependency out
// of the tree. Invariants:
//   - Input is the analysis View (what the analyst sees), never raw guest
//     events, so exclusions the analysis applies (Microsoft noise,
//     excluded domains) apply to exports too.
//   - Only indicators worth blocking leave: private, loopback, link-local
//     and other non-public addresses are dropped (the sandbox's own network,
//     an offline run's sinkhole), and so are local names (.local, .arpa).
//   - Deterministic: IOCs are deduplicated and sorted, and every STIX/MISP
//     id is a UUIDv5 of the session and the value, so exporting a session
//     twice gives identical files that SOC tools deduplicate.
//   - C2 servers named by a malware configuration (#39, the View's Config
//     lane) are indicators like observed traffic, under the same address
//     rules, and are told apart only in their description: a configuration
//     says where the sample would call home, which a short or offline run
//     may never have tried, so "the sample contacted it" would be a claim
//     nobody checked. The host text in a configuration is the sample's own
//     bytes, so it is held to a strict hostname syntax here before it can
//     become something a SOC blocks.
package export

import (
	"encoding/json"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/anubhavg-icpl/cherry/internal/analysis"
)

// File is a hashed file: the sample (or one of its zip entries) or a drop.
type File struct {
	Name           string
	SHA256         string
	SHA1, MD5      string // the sample's only: drops are hashed with SHA-256
	Dropped        bool
	FromSampleFile bool // an entry of the uploaded zip
}

// Technique is one ATT&CK technique the sample showed.
type Technique struct{ ID, Name string }

// IOCs is everything a session exports.
type IOCs struct {
	Sample     string // the upload's name, or the URL of a URL run
	Verdict    string // analysis verdict level
	Files      []File
	Domains    []string
	IPs        []string
	URLs       []string
	Techniques []Technique
	// C2 marks the IPs and Domains entries that a malware configuration also
	// names (#39), keyed by the value as listed there. nil = none.
	C2 map[string]C2Info
}

// C2Info says an IP or domain indicator is a C2 server of a malware
// configuration.
type C2Info struct {
	Families []string // sorted, deduplicated: the families whose configuration names it
	Ports    []int    // sorted, deduplicated
	Observed bool     // the run's own traffic (network, DNS, HTTP) reached it too
}

// C2Note says in words that value (an entry of IPs or Domains) is a C2 server
// named by a malware configuration; "" when no configuration names it.
func (i IOCs) C2Note(value string) string {
	c, ok := i.C2[value]
	if !ok {
		return ""
	}
	text := "C2 server in the " + strings.Join(c.Families, "/") + " configuration"
	if len(c.Ports) > 0 {
		ports := make([]string, len(c.Ports))
		for n, p := range c.Ports {
			ports[n] = strconv.Itoa(p)
		}
		text += " (port " + strings.Join(ports, ", ") + ")"
	}
	return text
}

// describe is the description STIX and MISP give an IP or domain indicator:
// seen is the usual one ("Address the sample contacted"), kept when the
// value was observed; a configuration-only C2 gets its own wording.
func (i IOCs) describe(value, seen string) string {
	note := i.C2Note(value)
	switch {
	case note == "":
		return seen
	case i.C2[value].Observed:
		return seen + "; " + note
	}
	return note
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Collect gathers the IOCs from a session's view.
func Collect(v analysis.View) IOCs {
	out := IOCs{Verdict: v.Verdict.Level}
	files := map[string]File{}
	var info struct {
		Name   string `json:"name"`
		URL    string `json:"url"`
		SHA256 string `json:"sha256"`
		SHA1   string `json:"sha1"`
		MD5    string `json:"md5"`
		Files  []struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
			SHA1   string `json:"sha1"`
			MD5    string `json:"md5"`
		} `json:"files"`
	}
	if len(v.Sample) > 0 && json.Unmarshal(v.Sample, &info) == nil {
		out.Sample = info.Name
		if info.URL != "" {
			out.Sample = info.URL
			out.URLs = append(out.URLs, info.URL)
		}
		if sha256Hex.MatchString(info.SHA256) {
			files[info.SHA256] = File{Name: info.Name, SHA256: info.SHA256, SHA1: info.SHA1, MD5: info.MD5}
		}
		for _, f := range info.Files {
			if sha256Hex.MatchString(f.SHA256) {
				files[f.SHA256] = File{Name: f.Name, SHA256: f.SHA256, SHA1: f.SHA1, MD5: f.MD5, FromSampleFile: true}
			}
		}
	}
	// Paths the session created (#41): a "File modified" card only counts as
	// a drop when the sample created that path too; a modified pre-existing
	// file (the user's .bashrc) is evidence, but its hash identifies nothing
	// beyond that machine and would pollute blocklists. Card titles are the
	// analysis fileCard ones (internal/analysis/enrich.go).
	created := map[string]bool{}
	for _, c := range v.File {
		if c.Title == "File created" {
			created[detail(c, "Path")] = true
		}
	}
	for _, c := range v.File {
		if c.Title == "File modified" && !created[detail(c, "Path")] {
			continue
		}
		// Only content the guest uploaded (Download set): a hash of a file
		// that was deleted or too big is evidence, but not shareable content.
		if c.Download == "" || !sha256Hex.MatchString(c.Download) {
			continue
		}
		// Not drops: the sample's files come from v.Sample above, and a
		// memory dump's hash is on no disk an IOC consumer will look at.
		if c.Title == analysis.TitleSampleFile || c.Title == analysis.TitleMemdump {
			continue
		}
		if _, ok := files[c.Download]; !ok {
			files[c.Download] = File{Name: baseName(detail(c, "Path")), SHA256: c.Download, Dropped: true}
		}
	}
	for _, f := range files {
		out.Files = append(out.Files, f)
	}
	sort.Slice(out.Files, func(i, j int) bool { return out.Files[i].SHA256 < out.Files[j].SHA256 })

	domains, ips, urls := set{}, set{}, set{}
	for _, u := range out.URLs {
		urls.add(u)
	}
	addIP := func(s string) {
		if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil && public(a) {
			ips.add(a.Unmap().String())
		}
	}
	for _, c := range v.Net {
		addIP(detail(c, "Remote address"))
	}
	for _, c := range v.DNS {
		if d := strings.TrimSuffix(strings.ToLower(detail(c, "Name")), "."); isDomain(d) {
			domains.add(d)
		}
		for _, kv := range c.Detail {
			if kv.Group == "Answers" {
				addIP(kv.Value)
			}
		}
	}
	for _, c := range v.HTTP {
		u, err := url.Parse(detail(c, "URL"))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		h := u.Hostname()
		if a, err := netip.ParseAddr(h); err == nil {
			if !public(a) {
				continue // the sandbox's own services
			}
			ips.add(a.Unmap().String())
		} else if isDomain(strings.ToLower(h)) {
			domains.add(strings.ToLower(h))
		} else {
			continue
		}
		urls.add(u.String())
	}
	// What the run's traffic reached, before any configuration adds to the
	// sets: Observed must not turn true because an earlier configuration
	// named the same server.
	trafficIPs, trafficDomains := maps.Clone(ips), maps.Clone(domains)
	for _, c := range v.Config {
		if c.Config == nil {
			continue
		}
		fam := familyName(c.Config.Family)
		for _, srv := range c.Config.C2 {
			value, isIP, ok := c2Indicator(srv.Host)
			if !ok || srv.Port < 1 || srv.Port > 65535 {
				continue
			}
			list, traffic := domains, trafficDomains
			if isIP {
				list, traffic = ips, trafficIPs
			}
			if out.C2 == nil {
				out.C2 = map[string]C2Info{}
			}
			info := out.C2[value]
			info.Observed = info.Observed || traffic[value]
			if !slices.Contains(info.Families, fam) {
				info.Families = append(info.Families, fam)
			}
			if !slices.Contains(info.Ports, srv.Port) {
				info.Ports = append(info.Ports, srv.Port)
			}
			out.C2[value] = info
			list.add(value)
		}
	}
	for value, info := range out.C2 {
		slices.Sort(info.Families)
		slices.Sort(info.Ports)
		out.C2[value] = info
	}
	out.Domains, out.IPs, out.URLs = domains.sorted(), ips.sorted(), urls.sorted()

	seen := map[string]bool{}
	for _, lane := range [][]analysis.Card{v.Proc, v.Reg, v.File, v.Net, v.HTTP, v.DNS} {
		for _, c := range lane {
			for _, t := range c.Tags {
				if !seen[t.ID] {
					seen[t.ID] = true
					name := analysis.AttackName(t.ID)
					if name == "" {
						name = t.Name
					}
					out.Techniques = append(out.Techniques, Technique{ID: t.ID, Name: name})
				}
			}
		}
	}
	sort.Slice(out.Techniques, func(i, j int) bool { return out.Techniques[i].ID < out.Techniques[j].ID })
	return out
}

// public: an address a SOC could block. netip's IsPrivate covers RFC 1918
// and fc00::/7; CGNAT (RFC 6598) and documentation ranges are left out too.
func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 shared address space
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 documentation
}

// c2Indicator turns the host of a configuration's C2 entry into an indicator
// value: a public IP literal (isIP), or a domain with a strict hostname
// syntax. ok is false for anything else, which stays on the card as text.
func c2Indicator(host string) (value string, isIP, ok bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if a, err := netip.ParseAddr(host); err == nil {
		if !public(a) {
			return "", false, false
		}
		return a.Unmap().String(), true, true
	}
	if validHostname(host) && isDomain(host) {
		return host, false, true
	}
	return "", false, false
}

// validHostname: LDH labels (RFC 1123 section 2.1) of 1-63 characters, at
// least two of them, 253 in all, and a top label that is not all digits
// (that is a malformed address, not a name). Underscores are tolerated in
// the labels before the last: they occur in real DNS names, and a
// configuration that has one should still be listed.
func validHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	for n, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' && n < len(labels)-1) {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// familyName bounds a family name taken from the view: it is written into
// descriptions that SOC tools show.
func familyName(f string) string {
	if r := []rune(f); len(r) > 64 {
		f = string(r[:64])
	}
	return f
}

func isDomain(d string) bool {
	if d == "" || !strings.Contains(d, ".") || strings.ContainsAny(d, " /\\:@") {
		return false
	}
	for _, local := range []string{".local", ".arpa", ".localdomain", ".internal", ".lan", ".home.arpa"} {
		if strings.HasSuffix(d, local) {
			return false
		}
	}
	_, err := netip.ParseAddr(d)
	return err != nil // an IP literal is not a domain
}

func detail(c analysis.Card, key string) string {
	for _, kv := range c.Detail {
		if kv.Key == key && kv.Group == "" {
			return kv.Value
		}
	}
	return ""
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

type set map[string]bool

func (s set) add(v string) { s[v] = true }
func (s set) sorted() []string {
	out := make([]string, 0, len(s))
	for v := range s {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
