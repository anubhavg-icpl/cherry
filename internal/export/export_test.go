package export

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/analysis"
)

const (
	h1 = "1111111111111111111111111111111111111111111111111111111111111111"
	h2 = "2222222222222222222222222222222222222222222222222222222222222222"
	h3 = "3333333333333333333333333333333333333333333333333333333333333333"
)

func kv(k, v string) analysis.KV { return analysis.KV{Key: k, Value: v} }

// fixture: a session with one IOC of every kind and the noise next to it
// that must not leave (sandbox addresses, sinkhole answers, local names,
// files whose content was not uploaded).
func fixture() analysis.View {
	tag := func(id string) []analysis.Tag { return []analysis.Tag{{ID: id, Name: "cherry name", Why: "x"}} }
	return analysis.View{
		Verdict: analysis.Verdict{Level: "malicious"},
		Sample:  json.RawMessage(`{"name":"invoice.zip","sha256":"` + h1 + `","sha1":"aa","md5":"bb","files":[{"name":"invoice.exe","sha256":"` + h2 + `","sha1":"cc","md5":"dd"}]}`),
		File: []analysis.Card{
			{Detail: []analysis.KV{kv("Path", `C:\Users\a\AppData\Roaming\upd.dll`)}, Download: h3, Tags: tag("T1547.001")},
			{Detail: []analysis.KV{kv("Path", "/tmp/gone")}, Download: ""}, // deleted: no content
			// a memory dump's hash is on no disk: not a dropped-file IOC
			{Title: analysis.TitleMemdump, Detail: []analysis.KV{kv("Path", `C:\x\asyncrat.exe`)}, Download: strings.Repeat("4", 64)},
		},
		Net: []analysis.Card{
			{Detail: []analysis.KV{kv("Remote address", "93.184.215.14")}},
			{Detail: []analysis.KV{kv("Remote address", "192.168.222.1")}},
			{Detail: []analysis.KV{kv("Remote address", "2606:4700::6810:84e5")}},
			{Detail: []analysis.KV{kv("Remote address", "203.0.113.5")}}, // documentation range
		},
		DNS: []analysis.Card{
			{Detail: []analysis.KV{kv("Name", "C2.Evil.example."), {Key: "Answer", Value: "104.20.23.154", Group: "Answers"}, {Key: "Answer", Value: "198.18.0.9", Group: "Answers"}, {Key: "Answer", Value: "CNAME cdn.example", Group: "Answers"}}},
			{Detail: []analysis.KV{kv("Name", "printer.local")}},
			{Detail: []analysis.KV{kv("Name", "c2.evil.example"), {Key: "Answer", Value: "192.168.222.1", Group: "Answers"}}},
		},
		HTTP: []analysis.Card{
			{Detail: []analysis.KV{kv("URL", "http://c2.evil.example/gate.php?id='1'")}, Tags: tag("T1071.004")},
			{Detail: []analysis.KV{kv("URL", "http://192.168.222.1:8000/api/x")}},
		},
	}
}

func TestCollectKeepsOnlyShareableIndicators(t *testing.T) {
	io := Collect(fixture())
	if io.Sample != "invoice.zip" || io.Verdict != "malicious" {
		t.Fatalf("header: %+v", io)
	}
	if len(io.Files) != 3 || io.Files[0].SHA256 != h1 || io.Files[0].MD5 != "bb" || !io.Files[1].FromSampleFile ||
		io.Files[2].Name != "upd.dll" || !io.Files[2].Dropped {
		t.Fatalf("files: %+v", io.Files)
	}
	if strings.Join(io.Domains, ",") != "c2.evil.example" {
		t.Fatalf("domains: %v", io.Domains)
	}
	if strings.Join(io.IPs, ",") != "104.20.23.154,2606:4700::6810:84e5,93.184.215.14" {
		t.Fatalf("ips: %v", io.IPs)
	}
	if strings.Join(io.URLs, ",") != "http://c2.evil.example/gate.php?id='1'" {
		t.Fatalf("urls: %v", io.URLs)
	}
	// Names come from the ATT&CK release, not Cherry's labels.
	if len(io.Techniques) != 2 || io.Techniques[0] != (Technique{"T1071.004", "DNS"}) || io.Techniques[1].Name != "Registry Run Keys / Startup Folder" {
		t.Fatalf("techniques: %+v", io.Techniques)
	}
}

// The STIX 2.1 properties every object needs (sections 3.x, 4.x), patterns
// with the quote escaped (9.2), refs that resolve, and identical bytes on
// a second export.
func TestSTIXBundleIsValidAndDeterministic(t *testing.T) {
	gen := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	b, err := STIX("5c2cc5ca-c001-473c-867b-4b452686d3a7", gen, Collect(fixture()))
	if err != nil {
		t.Fatal(err)
	}
	again, _ := STIX("5c2cc5ca-c001-473c-867b-4b452686d3a7", gen, Collect(fixture()))
	if !bytes.Equal(b, again) {
		t.Fatal("two exports of one session differ")
	}
	var bun struct {
		Type    string           `json:"type"`
		ID      string           `json:"id"`
		Objects []map[string]any `json:"objects"`
	}
	if err := json.Unmarshal(b, &bun); err != nil || bun.Type != "bundle" || !strings.HasPrefix(bun.ID, "bundle--") {
		t.Fatalf("bundle: %v %s", err, b[:80])
	}
	ids := map[string]bool{}
	byType := map[string]int{}
	var report map[string]any
	var patterns []string
	for _, o := range bun.Objects {
		typ, _ := o["type"].(string)
		id, _ := o["id"].(string)
		if !strings.HasPrefix(id, typ+"--") || len(id) != len(typ)+2+36 || o["spec_version"] != "2.1" ||
			o["created"] != o["modified"] || !strings.HasSuffix(o["created"].(string), "Z") {
			t.Fatalf("common properties: %v", o)
		}
		ids[id] = true
		byType[typ]++
		switch typ {
		case "report":
			report = o
		case "indicator":
			if o["pattern_type"] != "stix" || o["valid_from"] == nil || o["created_by_ref"] == nil {
				t.Fatalf("indicator: %v", o)
			}
			patterns = append(patterns, o["pattern"].(string))
		case "attack-pattern":
			ref := o["external_references"].([]any)[0].(map[string]any)
			if ref["source_name"] != "mitre-attack" || (ref["external_id"] == "T1547.001" && ref["url"] != "https://attack.mitre.org/techniques/T1547/001/") {
				t.Fatalf("attack-pattern: %v", o)
			}
		}
	}
	if byType["identity"] != 1 || byType["report"] != 1 || byType["indicator"] != 3+1+3+1 || byType["attack-pattern"] != 2 {
		t.Fatalf("objects: %v", byType)
	}
	for _, r := range report["object_refs"].([]any) {
		if !ids[r.(string)] {
			t.Fatalf("dangling ref %v", r)
		}
	}
	if len(report["object_refs"].([]any)) != len(bun.Objects)-1 {
		t.Fatalf("report refs %d of %d objects", len(report["object_refs"].([]any)), len(bun.Objects))
	}
	want := map[string]bool{
		`[file:hashes.'SHA-256' = '` + h3 + `']`:                   true,
		`[domain-name:value = 'c2.evil.example']`:                  true,
		`[ipv6-addr:value = '2606:4700::6810:84e5']`:               true,
		`[url:value = 'http://c2.evil.example/gate.php?id=\'1\'']`: true,
		`[ipv4-addr:value = '93.184.215.14']`:                      true,
	}
	for _, p := range patterns {
		delete(want, p)
	}
	if len(want) != 0 {
		t.Fatalf("patterns missing %v\nhave %v", want, patterns)
	}
}

func TestMISPEventCarriesIndicatorsAndATTACKGalaxy(t *testing.T) {
	gen := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	b, err := MISP("5c2cc5ca-c001-473c-867b-4b452686d3a7", gen, Collect(fixture()))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Event struct {
			UUID, Info, Date, ThreatLevel, Distribution string
			Attribute                                   []mispAttribute
			Tag                                         []mispTag
		}
	}
	// field names differ from Go's: decode by hand
	var raw map[string]map[string]json.RawMessage
	json.Unmarshal(b, &raw)
	e := raw["Event"]
	json.Unmarshal(e["Attribute"], &doc.Event.Attribute)
	json.Unmarshal(e["Tag"], &doc.Event.Tag)
	str := func(k string) string { var s string; json.Unmarshal(e[k], &s); return s }
	if str("threat_level_id") != "1" || str("distribution") != "0" || str("date") != "2026-12-06" || len(str("uuid")) != 36 ||
		!strings.Contains(str("info"), "invoice.zip (malicious)") {
		t.Fatalf("event: %s", b)
	}
	got := map[string]string{}
	for _, a := range doc.Event.Attribute {
		got[a.Type+" "+a.Value] = a.Category
		if !a.ToIDS || len(a.UUID) != 36 {
			t.Fatalf("attribute: %+v", a)
		}
	}
	for k, cat := range map[string]string{
		"filename|sha256 invoice.zip|" + h1:          "Payload delivery",
		"md5 bb":                                     "Payload delivery",
		"filename|sha256 upd.dll|" + h3:              "Artifacts dropped",
		"domain c2.evil.example":                     "Network activity",
		"ip-dst 93.184.215.14":                       "Network activity",
		"url http://c2.evil.example/gate.php?id='1'": "Network activity",
	} {
		if got[k] != cat {
			t.Errorf("attribute %q: category %q (have %v)", k, got[k], got)
		}
	}
	tags := ""
	for _, tg := range doc.Event.Tag {
		tags += tg.Name + "\n"
	}
	if !strings.Contains(tags, "tlp:amber\n") || !strings.Contains(tags, `misp-galaxy:mitre-attack-pattern="Registry Run Keys / Startup Folder - T1547.001"`) {
		t.Fatalf("tags: %s", tags)
	}
}

// #41: a file that existed before the run and was modified (a user's
// .bashrc) is evidence, but its hash identifies nothing beyond that machine;
// a file the sample created and then rewrote is still its drop.
func TestModifiedPreexistingFileIsNotADroppedIOC(t *testing.T) {
	h5, h6, h7 := strings.Repeat("5", 64), strings.Repeat("6", 64), strings.Repeat("7", 64)
	v := analysis.View{File: []analysis.Card{ // newest first, as the view orders them
		{Title: "File modified", Detail: []analysis.KV{kv("Path", "/home/u/.bashrc")}, Download: h5},
		{Title: "File modified", Detail: []analysis.KV{kv("Path", "/tmp/stage2")}, Download: h7},
		{Title: "File created", Detail: []analysis.KV{kv("Path", "/tmp/stage2")}, Download: h6},
	}}
	got := map[string]bool{}
	for _, f := range Collect(v).Files {
		got[f.SHA256] = true
	}
	if got[h5] || !got[h6] || !got[h7] {
		t.Fatalf("dropped files %v: want the created file's two versions and not the modified .bashrc", got)
	}
}

// === #39: C2 servers from malware configurations ===

func c2card(family string, servers ...analysis.C2Server) analysis.Card {
	return analysis.Card{Kind: "config", Title: analysis.TitleConfig, Config: &analysis.ConfigInfo{Family: family, C2: servers}}
}

func tlsOn() *bool { b := true; return &b }

// A configuration's C2 servers are indicators under the same rules as
// observed traffic: public addresses and real names only, and the same
// value seen in the traffic and the configuration is one indicator.
func TestConfigC2ServersBecomeIndicatorsUnderTheSameAddressRules(t *testing.T) {
	v := fixture() // 93.184.215.14 (net) and c2.evil.example (dns, http) are observed
	v.Config = []analysis.Card{c2card("Remcos",
		analysis.C2Server{Host: "93.184.215.14", Port: 2404, TLS: tlsOn()}, // observed too
		analysis.C2Server{Host: "93.184.216.34", Port: 2404},               // configuration only
		analysis.C2Server{Host: "203.0.113.7", Port: 2404},                 // documentation range: not shareable
		analysis.C2Server{Host: "192.168.1.5", Port: 80},                   // private
		analysis.C2Server{Host: "C2.Evil.Example.", Port: 2405},            // observed, spelled differently
		analysis.C2Server{Host: "new-c2.example.net", Port: 2405},          // configuration only
		analysis.C2Server{Host: "printer.local", Port: 80},                 // local name
		analysis.C2Server{Host: "late.example.net", Port: 0},               // no valid port: not a host:port
		analysis.C2Server{Host: "late2.example.net", Port: 65536},
	)}
	io := Collect(v)
	if strings.Join(io.Domains, ",") != "c2.evil.example,new-c2.example.net" {
		t.Fatalf("domains: %v", io.Domains)
	}
	if strings.Join(io.IPs, ",") != "104.20.23.154,2606:4700::6810:84e5,93.184.215.14,93.184.216.34" {
		t.Fatalf("ips: %v", io.IPs)
	}
	for value, want := range map[string]C2Info{
		"93.184.215.14":      {Families: []string{"Remcos"}, Ports: []int{2404}, Observed: true},
		"93.184.216.34":      {Families: []string{"Remcos"}, Ports: []int{2404}},
		"c2.evil.example":    {Families: []string{"Remcos"}, Ports: []int{2405}, Observed: true},
		"new-c2.example.net": {Families: []string{"Remcos"}, Ports: []int{2405}},
	} {
		got := io.C2[value]
		if !reflect.DeepEqual(got, want) {
			t.Errorf("C2[%q] = %+v, want %+v", value, got, want)
		}
	}
	if len(io.C2) != 4 {
		t.Errorf("C2 = %+v", io.C2)
	}
}

// The host text is the sample's own bytes: whatever the extractor let
// through, only a syntactically valid host name may reach a blocklist.
func TestConfigHostsMustBeValidHostnamesOrPublicAddresses(t *testing.T) {
	good := map[string]string{
		"UPPER.EXAMPLE.NET":     "upper.example.net",
		"xn--bcher-kva.example": "xn--bcher-kva.example",
		"a-b.c-d.example.org":   "a-b.c-d.example.org",
		"sub_domain.example.io": "sub_domain.example.io", // underscores are tolerated before the last label
		"2606:4700::6810:84e5":  "2606:4700::6810:84e5",
		"::ffff:93.184.216.34":  "93.184.216.34",
	}
	bad := []string{"bad host.example", "evil.example/path", "a..b.example", "-lead.example", "trail-.example",
		"x.123", "single", "last_.under_score", ".example.net", "ex ample.net", strings.Repeat("a", 64) + ".example",
		"foo.local", "1.2.3.4.5", "a:b.example", "user@host.example", "", "<script>.example", "1.2.3", "café.example", "t\x00.example",
		"example.net;rm -rf", "::1", "fe80::1", "10.0.0.1", "0x7f.0.0.1"}
	var servers []analysis.C2Server
	for h := range good {
		servers = append(servers, analysis.C2Server{Host: h, Port: 80})
	}
	for _, h := range bad {
		servers = append(servers, analysis.C2Server{Host: h, Port: 80})
	}
	v := analysis.View{Config: []analysis.Card{c2card("Remcos", servers...)}}
	io := Collect(v)
	got := map[string]bool{}
	for _, s := range append(append([]string{}, io.Domains...), io.IPs...) {
		got[s] = true
	}
	for in, want := range good {
		if !got[want] {
			t.Errorf("%q: %q is not an indicator (have %v)", in, want, got)
		}
		delete(got, want)
	}
	if len(got) != 0 {
		t.Errorf("indicators from hosts that must be refused: %v", got)
	}
}

// STIX and MISP must not say "the sample contacted it" of a server the
// configuration merely names; observed ones keep their sentence.
func TestC2IndicatorsSayWhereTheyCameFrom(t *testing.T) {
	v := fixture()
	v.Config = []analysis.Card{
		c2card("Remcos", analysis.C2Server{Host: "93.184.216.34", Port: 2404}, analysis.C2Server{Host: "c2.evil.example", Port: 2405},
			analysis.C2Server{Host: "new-c2.example.net", Port: 2404}),
		c2card("AnotherRat", analysis.C2Server{Host: "93.184.216.34", Port: 80}),
	}
	io := Collect(v)
	gen := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	want := map[string]string{
		"93.184.216.34":      "C2 server in the AnotherRat/Remcos configuration (port 80, 2404)",
		"c2.evil.example":    "Domain the sample looked up; C2 server in the Remcos configuration (port 2405)",
		"new-c2.example.net": "C2 server in the Remcos configuration (port 2404)",
		"93.184.215.14":      "Address the sample contacted", // observed, no configuration names it
	}
	b, err := STIX("5c2cc5ca-c001-473c-867b-4b452686d3a7", gen, io)
	if err != nil {
		t.Fatal(err)
	}
	var bun struct{ Objects []map[string]any }
	if err := json.Unmarshal(b, &bun); err != nil {
		t.Fatal(err)
	}
	stix := map[string]string{}
	for _, o := range bun.Objects {
		if o["type"] == "indicator" {
			stix[o["name"].(string)], _ = o["description"].(string)
		}
	}
	m, err := MISP("5c2cc5ca-c001-473c-867b-4b452686d3a7", gen, io)
	if err != nil {
		t.Fatal(err)
	}
	var ev struct {
		Event struct{ Attribute []mispAttribute }
	}
	if err := json.Unmarshal(m, &ev); err != nil {
		t.Fatal(err)
	}
	misp := map[string]string{}
	for _, a := range ev.Event.Attribute {
		misp[a.Value] = a.Comment
	}
	for value, desc := range want {
		if stix[value] != desc {
			t.Errorf("STIX %s: %q, want %q", value, stix[value], desc)
		}
		if misp[value] != desc {
			t.Errorf("MISP %s: %q, want %q", value, misp[value], desc)
		}
	}
	// One indicator per value however many configurations name it, and
	// the same bytes on a second export.
	if n := strings.Count(string(b), "93.184.216.34'"); n != 1 {
		t.Errorf("STIX has %d indicators for 93.184.216.34", n)
	}
	again, _ := STIX("5c2cc5ca-c001-473c-867b-4b452686d3a7", gen, Collect(v))
	if !bytes.Equal(b, again) {
		t.Error("two exports differ")
	}
}

// A view without a configuration exports exactly what it did before #39.
func TestViewWithoutConfigurationHasNoC2Marks(t *testing.T) {
	if io := Collect(fixture()); io.C2 != nil {
		t.Fatalf("C2 = %+v", io.C2)
	}
	v := fixture()
	v.Config = []analysis.Card{{Kind: "config"}} // a card without its structured side
	if io := Collect(v); io.C2 != nil || len(io.IPs) != 3 {
		t.Fatalf("C2 = %+v, ips %v", io.C2, io.IPs)
	}
}
