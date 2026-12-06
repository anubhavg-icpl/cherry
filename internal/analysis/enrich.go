// Package analysis (enrich.go): Build turns session events into cards. Ported
// with the same rules the original UI applied.
//
// Invariants:
//   - Build is pure over its inputs; the Enricher only holds read-only lookup
//     data (GeoIP reader, country table, parsed exclusion prefixes).
//   - Guest data is hostile and malformed-prone: any single bad event/value is
//     skipped, never allowed to abort the whole pass.
//   - No DNS lookups, ever (see httpExcluded).
package analysis

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/anubhavg-icpl/cherry/internal/malcfg"
	"github.com/anubhavg-icpl/cherry/internal/session"
	"github.com/anubhavg-icpl/cherry/internal/staticinfo"
	geoip2 "github.com/oschwald/geoip2-golang/v2"
)

// Benign-noise exclusions: Windows/Microsoft/CDN traffic every guest makes.
var (
	excludeFQDN = []string{"localhost", "akamaitechnologies.com", "microsoft.com", "windowsupdate.com"}
	// ::1 and :: are the IPv6 spellings of 127.0.0.1 and 0.0.0.0.
	excludeIPs = []netip.Addr{
		netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("::"), netip.MustParseAddr("::1"),
	}
)

type country struct {
	IsoCode   string `json:"isoCode"`
	EmojiFlag string `json:"emojiFlag"`
	Country   string `json:"country"`
}

// Enricher holds the read-only lookup data. Safe for concurrent Build calls.
type Enricher struct {
	geo       *geoip2.Reader
	countries map[string]country
	prefixes  []netip.Prefix // 192.168.0.0/16 + the Microsoft ranges, parsed once
}

// NewEnricher loads the GeoLite2 country DB, countries.json and the Microsoft
// public-IP CSV (header row, then "prefix, description").
func NewEnricher(geoDB, countriesJSON, msftCSV string) (*Enricher, error) {
	raw, err := os.ReadFile(countriesJSON)
	if err != nil {
		return nil, err
	}
	var list []country
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("analysis: %s: %w", countriesJSON, err)
	}
	e := &Enricher{countries: make(map[string]country, len(list)), prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}}
	for _, c := range list {
		e.countries[c.IsoCode] = c
	}

	f, err := os.Open(msftCSV)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1 // rows carry a free-text second column
	rows, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("analysis: %s: %w", msftCSV, err)
	}
	for i, row := range rows {
		if i == 0 || len(row) == 0 {
			continue
		}
		// The file mixes IPv4 and IPv6 prefixes; Prefix.Contains is false across
		// families, where Python's `addr in network` raised TypeError.
		if p, err := netip.ParsePrefix(strings.TrimSpace(row[0])); err == nil {
			e.prefixes = append(e.prefixes, p.Masked())
		}
	}

	if e.geo, err = geoip2.Open(geoDB); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *Enricher) Close() error { return e.geo.Close() }

// === JSON helpers ===

type pair struct {
	k string
	v json.RawMessage
}

// obj is a decoded JSON object that keeps the guest's key order, because the
// AI summary lists fields in that order (Python dict order).
type obj []pair

func (o obj) raw(k string) json.RawMessage {
	for _, p := range o {
		if p.k == k {
			return p.v
		}
	}
	return nil
}

// get returns the stringified value, or "" for missing/null.
func (o obj) get(k string) string { return str(o.raw(k)) }

// or returns get(k) or def when missing/null/empty.
func (o obj) or(k, def string) string {
	if s := o.get(k); s != "" {
		return s
	}
	return def
}

// str renders any JSON value as text without ever failing: strings unquoted,
// null as "", numbers/arrays/objects as compact JSON. Python sliced Value and
// Body directly and crashed on numbers, lists and null.
func str(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	if raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
	}
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return string(raw)
	}
	return b.String()
}

func parseObj(raw json.RawMessage) (obj, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	var o obj
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, false
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return nil, false
		}
		o = append(o, pair{kt.(string), v})
	}
	return o, true
}

// objects accepts one object or an array of them: the guest batches several
// records per POST but may send a lone object. Non-object elements are dropped.
func objects(data json.RawMessage) []obj {
	data = bytes.TrimSpace(data)
	var elems []json.RawMessage
	if len(data) > 0 && data[0] == '[' {
		if json.Unmarshal(data, &elems) != nil {
			return nil
		}
	} else {
		elems = []json.RawMessage{data}
	}
	var out []obj
	for _, el := range elems {
		if o, ok := parseObj(el); ok {
			out = append(out, o)
		}
	}
	return out
}

func trunc(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func summary(o obj) string {
	var b strings.Builder
	for _, p := range o {
		b.WriteString(p.k + ": " + str(p.v) + "\n")
	}
	return b.String()
}

// === Build ===

// Build renders the view at `until` (unix ms; 0 = whole session). Events are
// expected in time order (session.Store guarantees it).
func (e *Enricher) Build(events []session.Event, until int64) View {
	v := View{Config: []Card{}, Verdict: Verdict{Level: "none", Reasons: []string{}}}
	if len(events) == 0 {
		return v
	}
	// "ids" and "capa" events are written after the fact (ids.go, capa.go):
	// they place no time.
	first, last := int64(0), int64(0)
	for _, ev := range events {
		if ev.Type == "ids" || ev.Type == "capa" {
			continue
		}
		if first == 0 {
			first, last = ev.TS, ev.TS
		}
		first, last = min(first, ev.TS), max(last, ev.TS)
	}
	v.Duration = (last - first) / 1000

	baseline := baselinePIDs(events)
	var tree []obj // latest proctree snapshot at or before `until`

	// Stored drops (guestapi "drop" events) arrive after their file event:
	// collect them first so the file card can offer the download.
	// YARA matches (#31, host-written "yara" events {"SHA256","Matches"})
	// likewise follow their drop.
	stored := map[string]bool{}
	yara := map[string][]YaraMatch{}
	var alerts []IDSAlert
	capa := map[string][]CapaCapability{}
	static := map[string]staticinfo.Info{}
	for _, ev := range events {
		if ev.Type == "static" { // about content, like capa (static.go)
			var s staticinfo.Info
			if json.Unmarshal(ev.Data, &s) == nil && validSHA256(s.SHA256) != "" {
				static[s.SHA256] = s
			}
			continue
		}
		if ev.Type == "capa" { // about content, not time: never cut by the replay position
			var c CapaEvent
			if json.Unmarshal(ev.Data, &c) == nil && c.SHA256 != "" {
				capa[c.SHA256] = c.Capabilities
			}
			continue
		}
		if ev.Type == "ids" { // by each alert's packet time, not the event's
			var e IDSEvent
			json.Unmarshal(ev.Data, &e)
			for _, a := range e.Alerts {
				if until == 0 || a.TS <= until {
					alerts = append(alerts, a)
				}
			}
			continue
		}
		if until > 0 && ev.TS > until {
			continue
		}
		switch ev.Type {
		case "drop", "samplefile": // both name content the host stored (samplefile.go)
			for _, o := range objects(ev.Data) {
				stored[o.get("SHA256")] = true
			}
		case "yara":
			var y YaraEvent
			if json.Unmarshal(ev.Data, &y) == nil && y.SHA256 != "" {
				yara[y.SHA256] = y.Matches
			}
		}
	}

	for _, ev := range events {
		if until > 0 && ev.TS > until {
			continue
		}
		at := (ev.TS - first) / 1000
		if ev.Type == "proctree" {
			tree = objects(ev.Data)
			continue
		}
		if ev.Type == "sample" { // host-written hashes (internal/sample), not guest data
			v.Sample = ev.Data
			continue
		}
		if ev.Type == "guest" { // host-written binding (session/guest.go): who ran it, not activity
			var g session.GuestEvent
			if json.Unmarshal(ev.Data, &g) == nil {
				if a, err := netip.ParseAddr(g.IP); err == nil {
					v.Guest = a.String()
				}
			}
			continue
		}
		if ev.Type == "yara" || ev.Type == "ids" || ev.Type == "capa" || ev.Type == "static" { // host-written, handled above
			continue
		}
		if ev.Type == malcfg.EventType { // host-written (internal/malcfg), one configuration per event; scores nothing
			if c, ok := configCard(ev.Data, at); ok {
				v.Config = append(v.Config, c)
			}
			continue
		}
		// withContent joins what the host holds for this content: the
		// download, YARA matches, capa capabilities, static information.
		withContent := func(c Card, h string) Card {
			if h == "" {
				return c
			}
			if stored[h] {
				c.Download = h
			}
			if ms := yara[h]; len(ms) > 0 {
				c = withYara(c, ms)
			}
			if cs := capa[h]; len(cs) > 0 {
				c = withCapa(c, cs)
			}
			if s, ok := static[h]; ok {
				c = withStatic(c, s)
			}
			return c
		}
		for _, o := range objects(ev.Data) {
			tagged := func(c Card) Card {
				c.Tags = tagsFor(ev.Type, o)
				if c.Tags == nil {
					c.Tags = []Tag{}
				}
				return c
			}
			switch ev.Type {
			case "proc":
				v.Proc = append(v.Proc, withPID(tagged(procCard(o, at)), o.get("Id")))
			case "reg":
				v.Reg = append(v.Reg, tagged(regCard(o, at)))
			case "net":
				if c, ok := e.netCard(o, at); ok {
					v.Net = append(v.Net, withPID(tagged(c), o.get("OwningProcess")))
				}
			case "dns":
				if !fqdnExcluded(o.get("Name")) {
					v.DNS = append(v.DNS, tagged(dnsCard(o, at)))
				}
			case "file":
				v.File = append(v.File, withContent(tagged(fileCard(o, at)), o.get("SHA256")))
			case "samplefile":
				v.File = append(v.File, withContent(sampleFileCard(o, at), validSHA256(o.get("SHA256"))))
			case "memdump":
				v.File = append(v.File, withPID(withContent(memdumpCard(o, at), validSHA256(o.get("SHA256"))), o.get("PID")))
			case "httpdump":
				if !e.httpExcluded(o.get("Url")) {
					v.HTTP = append(v.HTTP, tagged(httpCard(o, at)))
				}
			}
		}
	}
	v.Proc, v.Reg, v.Net, v.HTTP, v.DNS = reverse(v.Proc), reverse(v.Reg), reverse(v.Net), reverse(v.HTTP), reverse(v.DNS)
	v.File, v.Config = reverse(v.File), reverse(v.Config)
	sort.SliceStable(alerts, func(i, j int) bool { return alerts[i].TS > alerts[j].TS }) // newest first, like every lane
	v.IDS = make([]Card, 0, len(alerts))
	for _, a := range alerts {
		v.IDS = append(v.IDS, idsCard(a, first))
	}
	flatten(tree, 0, baseline, &v.Tree)
	markTree(v.Tree, v.Proc, v.Reg, v.Net, v.HTTP, v.DNS, v.File)
	v.Matrix = matrixOf(v.Proc, v.Reg, v.Net, v.HTTP, v.DNS, v.File)
	v.Verdict = withIDSVerdict(withYaraVerdict(verdictOf(v.Proc, v.Reg, v.Net, v.HTTP, v.DNS, v.File), v.File), alerts)
	return v
}

func reverse(s []Card) []Card {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
	return s
}

// baselinePIDs: PIDs in the session's FIRST proctree snapshot are the OS
// baseline (always taken from the whole session, so scrubbing the replay slider
// does not change what counts as baseline).
func baselinePIDs(events []session.Event) map[string]bool {
	ids := map[string]bool{}
	for _, ev := range events {
		if ev.Type != "proctree" {
			continue
		}
		var walk func([]obj)
		walk = func(nodes []obj) {
			for _, n := range nodes {
				if p := n.get("pid"); p != "" {
					ids[p] = true
				}
				walk(objects(n.raw("childs")))
			}
		}
		walk(objects(ev.Data))
		break
	}
	return ids
}

// flatten walks pre-order. A baseline process is hidden only if it has no
// children; with children it stays so new descendants keep their context.
func flatten(nodes []obj, depth int, baseline map[string]bool, out *[]ProcNode) {
	for _, n := range nodes {
		kids := objects(n.raw("childs"))
		pid := n.get("pid") // the guest sends "pid"; Python read "id" and always showed Unknown
		if !(baseline[pid] && len(kids) == 0) {
			*out = append(*out, ProcNode{Name: n.or("name", "Unknown"), PID: or(pid, "Unknown"), Cmdline: n.or("cmdline", "Unknown"), Depth: depth})
		}
		flatten(kids, depth+1, baseline, out)
	}
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// === Cards ===
//
// Fields are the few values shown on the card (short, truncated); Detail is
// every value the guest sent, as labelled rows for the "Details" dialog. Both
// are plain text: the UI renders them with textContent, never as Markdown or
// HTML, because the guest (i.e. the malware) controls every value.

func procCard(o obj, at int64) Card {
	return Card{
		Kind: "proc", At: at, Title: "Process started",
		Fields: []KV{
			{Key: "Process", Value: o.or("ProcessName", "Unknown")},
			{Key: "Command line", Value: trunc(o.or("CommandLine", "Unknown"), cardValueMax)},
			{Key: "Parent", Value: o.or("ParentProcessName", "Unknown")},
		},
		Detail: []KV{
			{Key: "Process name", Value: o.or("ProcessName", "N/A")},
			{Key: "PID", Value: o.or("Id", "N/A")},
			{Key: "Path", Value: o.or("Path", "N/A")},
			{Key: "Parent process", Value: o.or("ParentProcessName", "N/A")},
			{Key: "Parent PID", Value: o.or("ParentProcessId", "N/A")},
			{Key: "Command line", Value: o.or("CommandLine", "N/A")},
		},
		Summary: summary(o),
	}
}

func regCard(o obj, at int64) Card {
	// Linux guests report autostart FILES in the same event (agent/persist.go):
	// PSPath is then a directory ("/etc/cron.d/"), never a registry hive.
	if dir := o.get("PSPath"); strings.HasPrefix(dir, "/") {
		file := dir + o.or("Name", "")
		return Card{
			Kind: "reg", At: at, Title: "Autostart file written",
			Fields: []KV{
				{Key: "File", Value: file},
				{Key: "Content", Value: trunc(o.or("Value", ""), cardValueMax)},
			},
			Detail: []KV{
				{Key: "File", Value: file},
				{Key: "Content", Value: o.or("Value", "N/A")},
			},
			Summary: summary(o),
		}
	}
	return Card{
		Kind: "reg", At: at, Title: "Registry value set",
		Fields: []KV{
			{Key: "Name", Value: o.or("Name", "Unknown")},
			{Key: "Value", Value: trunc(o.or("Value", "Unknown"), cardValueMax)},
		},
		Detail: []KV{
			{Key: "Key path", Value: o.or("PSPath", "N/A")},
			{Key: "Name", Value: o.or("Name", "N/A")},
			{Key: "Value", Value: o.or("Value", "N/A")},
		},
		Summary: summary(o),
	}
}

func (e *Enricher) netCard(o obj, at int64) (Card, bool) {
	// RemoteAddress may be null, IPv6 or carry a zone ("fe80::1%12"); anything
	// unparseable is skipped rather than aborting the pass (Python crashed).
	addr, err := netip.ParseAddr(o.get("RemoteAddress"))
	if err != nil {
		return Card{}, false
	}
	addr = addr.WithZone("").Unmap()
	host := o.get("HostName")
	if e.ipExcluded(addr) || fqdnExcluded(host) {
		return Card{}, false
	}
	remote := or(host, o.get("RemoteAddress"))

	// Unknown country is "N/A" with no flag; Python indexed with -1 and showed
	// the last entry of countries.json.
	where := "N/A"
	if rec, err := e.geo.Country(addr); err == nil {
		if c, ok := e.countries[rec.Country.ISOCode]; ok {
			where = c.EmojiFlag + " " + c.Country
		}
	}
	return Card{
		Kind: "net", At: at, Title: "Connection opened",
		Fields: []KV{{Key: "Remote", Value: remote}, {Key: "Country", Value: where}, {Key: "Process", Value: o.or("OwningProcessName", "Unknown")}},
		Detail: []KV{
			{Key: "Local address", Value: o.or("LocalAddress", "N/A")},
			{Key: "Local port", Value: o.or("LocalPort", "N/A")},
			{Key: "Remote address", Value: o.or("RemoteAddress", "N/A")},
			{Key: "Remote port", Value: o.or("RemotePort", "N/A")},
			{Key: "Country", Value: where},
			{Key: "State", Value: o.or("State", "N/A")},
			{Key: "Protocol", Value: o.or("Protocol", "N/A")},
			{Key: "Process", Value: o.or("OwningProcessName", "N/A")},
			{Key: "Process ID", Value: o.or("OwningProcess", "N/A")},
		},
		Summary: summary(o),
	}, true
}

// fileCard: one file change reported by the agent (agent.FileEvent).
func fileCard(o obj, at int64) Card {
	title := map[string]string{"created": "File created", "modified": "File modified", "deleted": "File deleted",
		"truncated": "File watch limit reached"}[o.get("Action")]
	if title == "" {
		title = "File activity"
	}
	hash := o.or("SHA256", "none")
	if n := o.get("Note"); n != "" && o.get("SHA256") == "" {
		hash = "none (" + n + ")"
	}
	return Card{
		Kind: "file", At: at, Title: title,
		Fields: []KV{
			{Key: "Path", Value: trunc(o.or("Path", o.or("Note", "Unknown")), cardValueMax)},
			{Key: "Size", Value: o.or("Size", "?") + " bytes"},
			{Key: "SHA-256", Value: trunc(hash, cardValueMax)},
		},
		Detail: []KV{
			{Key: "Action", Value: o.or("Action", "N/A")},
			{Key: "Path", Value: o.or("Path", "N/A")},
			{Key: "Size", Value: o.or("Size", "N/A")},
			{Key: "SHA-256", Value: o.or("SHA256", "N/A")},
			{Key: "Modified", Value: o.or("ModTime", "N/A")},
			{Key: "Note", Value: o.or("Note", "N/A")},
		},
		Summary: summary(o),
	}
}

// dnsCard: one lookup recorded by capture.DNSProxy (fields: DNSEvent).
// The answer list is shown in full in Details; the card keeps the first ones.
func dnsCard(o obj, at int64) Card {
	var arr []json.RawMessage
	_ = json.Unmarshal(o.raw("Answers"), &arr) // guest data: anything else means no answers
	var answers []string
	for _, a := range arr {
		answers = append(answers, str(a))
	}
	shown := "none"
	if len(answers) > 0 {
		shown = trunc(strings.Join(answers, ", "), cardValueMax)
	}
	detail := []KV{
		{Key: "Name", Value: o.or("Name", "N/A")},
		{Key: "Type", Value: o.or("Type", "N/A")},
		{Key: "Result", Value: o.or("Rcode", "N/A")},
		{Key: "Client", Value: o.or("Client", "N/A")},
		{Key: "Protocol", Value: o.or("Protocol", "N/A")},
	}
	for _, a := range answers {
		detail = append(detail, KV{Key: "Answer", Value: a, Group: "Answers"})
	}
	return Card{
		Kind: "dns", At: at, Title: "DNS lookup",
		Fields: []KV{
			{Key: "Name", Value: o.or("Name", "Unknown")},
			{Key: "Type", Value: o.or("Type", "?") + " · " + o.or("Rcode", "?")},
			{Key: "Answers", Value: shown},
		},
		Detail:  detail,
		Summary: summary(o),
	}
}

func httpCard(o obj, at int64) Card {
	body := o.or("Body", "N/A")
	detail := []KV{
		{Key: "URL", Value: o.or("Url", "N/A")},
		{Key: "Method", Value: o.or("Method", "N/A")},
	}
	if hs, ok := parseObj(o.raw("Headers")); ok {
		for _, h := range hs {
			detail = append(detail, KV{Key: h.k, Value: str(h.v), Group: "Headers"})
		}
	}
	detail = append(detail, KV{Key: "Body", Value: body, Group: "Body"})
	return Card{
		Kind: "http", At: at, Title: "HTTP request",
		Fields: []KV{{Key: "Method", Value: o.or("Method", "Unknown")}, {Key: "URL", Value: o.or("Url", "Unknown")}, {Key: "Body", Value: trunc(o.or("Body", "Unknown"), cardValueMax)}},
		Detail: detail,
		// Only these three, Body capped at 500, as the Python sent to the AI.
		Summary: fmt.Sprintf("Url: %s\nMethod: %s\nBody: %s\n", o.or("Url", "N/A"), o.or("Method", "N/A"), trunc(body, 500)),
	}
}

// cardValueMax caps a value on a card (runes); the full value is in Detail.
const cardValueMax = 120

// === Exclusion ===

func (e *Enricher) ipExcluded(a netip.Addr) bool {
	for _, x := range excludeIPs {
		if a == x {
			return true
		}
	}
	for _, p := range e.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func fqdnExcluded(host string) bool {
	host = strings.ToLower(host)
	for _, f := range excludeFQDN {
		if strings.Contains(host, f) {
			return true
		}
	}
	return false
}

// httpExcluded filters by hostname substring and by literal-IP CIDR only. The
// Python resolved the URL host with gethostbyname, i.e. the analyst's own
// resolver would be asked about malware-chosen names, leaking the analysis and
// letting malware probe the host's DNS. Hostnames that are not literal IPs are
// therefore shown unless they match an excluded FQDN.
func (e *Enricher) httpExcluded(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := u.Hostname()
	if fqdnExcluded(host) {
		return true
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return e.ipExcluded(a.WithZone("").Unmap())
	}
	return false
}
