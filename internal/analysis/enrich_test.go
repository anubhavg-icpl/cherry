package analysis

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/anubhavg-icpl/cherry/internal/session"
)

var (
	once sync.Once
	enr  *Enricher
	eerr error
)

func enricher(t *testing.T) *Enricher {
	t.Helper()
	once.Do(func() {
		enr, eerr = NewEnricher("../../db/GeoLite2-Country.mmdb", "../../db/countries.json", "../../db/msft-public-ips.csv")
	})
	if eerr != nil {
		t.Fatal(eerr)
	}
	return enr
}

func ev(ts int64, typ, data string) session.Event {
	return session.Event{TS: ts, Type: typ, Data: json.RawMessage(data)}
}

func netEv(ts int64, remote string, host string) session.Event {
	return ev(ts, "net", `{"RemoteAddress":`+remote+`,"RemotePort":443,"HostName":`+host+`,"OwningProcessName":"x.exe"}`)
}

// The host's "guest" binding record (session/guest.go) names who ran the
// session; it is not activity, so it makes no card and moves no verdict.
func TestGuestBindingIsShownNotTakenForGuestActivity(t *testing.T) {
	v := enricher(t).Build([]session.Event{ev(1000, "guest", `{"IP":"10.77.2.10"}`)}, 0)
	if v.Guest != "10.77.2.10" || len(v.Proc)+len(v.Net)+len(v.File)+len(v.DNS)+len(v.HTTP)+len(v.Reg) != 0 || v.Verdict.Level != "none" {
		t.Fatalf("view: guest %q, verdict %q, cards %+v", v.Guest, v.Verdict.Level, v)
	}
}

func TestProctreePIDReadFromPidField(t *testing.T) {
	v := enricher(t).Build([]session.Event{
		ev(500, "proctree", `[]`), // empty baseline so the node below is not hidden
		ev(1000, "proctree", `[{"name":"a.exe","pid":4242,"cmdline":"a","childs":[]}]`),
	}, 0)
	if len(v.Tree) != 1 || v.Tree[0].PID != "4242" {
		t.Fatalf("tree=%+v", v.Tree)
	}
}

func TestBaselineProcessesHidden(t *testing.T) {
	first := `[{"name":"sys","pid":4,"childs":[{"name":"svc","pid":5,"childs":[]}]},{"name":"idle","pid":9,"childs":[]}]`
	later := `[{"name":"sys","pid":4,"childs":[{"name":"svc","pid":5,"childs":[{"name":"mal","pid":77,"childs":[]}]}]},{"name":"idle","pid":9,"childs":[]}]`
	v := enricher(t).Build([]session.Event{ev(1000, "proctree", first), ev(5000, "proctree", later)}, 0)
	var names []string
	for _, n := range v.Tree {
		names = append(names, n.Name)
	}
	// idle (baseline leaf) hidden; sys/svc kept because they have children.
	if strings.Join(names, ",") != "sys,svc,mal" || v.Tree[2].Depth != 2 {
		t.Fatalf("tree=%+v", v.Tree)
	}
}

func TestUnknownCountryIsNA(t *testing.T) {
	v := enricher(t).Build([]session.Event{netEv(1000, `"10.1.2.3"`, `null`)}, 0)
	if len(v.Net) != 1 {
		t.Fatalf("net=%+v", v.Net)
	}
	if got := v.Net[0].Fields[1]; got.Value != "N/A" {
		t.Fatalf("country=%q (must be N/A, no flag)", got.Value)
	}
}

func TestKnownCountryHasFlag(t *testing.T) {
	v := enricher(t).Build([]session.Event{netEv(1000, `"8.8.8.8"`, `null`)}, 0)
	if len(v.Net) != 1 || !strings.Contains(v.Net[0].Fields[1].Value, "United States") {
		t.Fatalf("net=%+v", v.Net)
	}
}

func TestIPv6RemoteAddressDoesNotAbortBuild(t *testing.T) {
	v := enricher(t).Build([]session.Event{
		netEv(1000, `"2606:4700:4700::1111"`, `null`),
		netEv(2000, `"fe80::1%12"`, `null`),
		netEv(3000, `null`, `null`),
		netEv(4000, `"not-an-ip"`, `null`),
		netEv(5000, `"10.9.9.9"`, `null`),
	}, 0)
	// ipv6 shown, zoned link-local shown, null/garbage skipped, final v4 reached.
	if len(v.Net) != 3 {
		t.Fatalf("want 3 cards, got %d: %+v", len(v.Net), v.Net)
	}
}

func TestMicrosoftCIDRExcluded(t *testing.T) {
	// 1.186.0.0/16 is the first row of msft-public-ips.csv; the CSV also
	// contains IPv6 rows, which crashed the Python's mixed-family check.
	v := enricher(t).Build([]session.Event{
		netEv(1000, `"1.186.0.5"`, `null`),
		netEv(2000, `"192.168.1.1"`, `null`),
		netEv(3000, `"127.0.0.1"`, `null`),
		netEv(4000, `"0.0.0.0"`, `null`),
		netEv(5000, `"10.9.9.9"`, `"update.windowsupdate.com"`),
		netEv(6000, `"10.9.9.8"`, `"evil.example"`),
	}, 0)
	if len(v.Net) != 1 || v.Net[0].Fields[0].Value != "evil.example" {
		t.Fatalf("net=%+v", v.Net)
	}
}

func TestHTTPFilteringNeverResolvesDNS(t *testing.T) {
	// A non-IP, non-excluded hostname must be shown without any lookup
	// (".invalid" can never resolve, so a lookup-based filter would mis-handle it).
	v := enricher(t).Build([]session.Event{
		ev(1000, "httpdump", `{"Url":"http://c2.example.invalid/x","Method":"POST","Body":"abc","Headers":{"A":"b"}}`),
		ev(2000, "httpdump", `{"Url":"http://1.186.0.9:8080/","Method":"GET","Body":null}`),
		ev(3000, "httpdump", `{"Url":"https://login.microsoft.com/","Method":"GET","Body":""}`),
		ev(4000, "httpdump", `{"Url":"","Method":"GET"}`),
	}, 0)
	if len(v.HTTP) != 2 || !strings.Contains(v.HTTP[1].Summary, "c2.example.invalid") {
		t.Fatalf("http=%+v", v.HTTP)
	}
	if !hasDetail(v.HTTP[1].Detail, KV{Key: "A", Value: "b", Group: "Headers"}) {
		t.Fatalf("headers missing: %+v", v.HTTP[1].Detail)
	}
}

func TestHTTPSummaryOnlyUrlMethodBody500(t *testing.T) {
	body := strings.Repeat("é", 600)
	v := enricher(t).Build([]session.Event{ev(1000, "httpdump", `{"Url":"http://a.test/","Method":"POST","Body":"`+body+`","Headers":{"Cookie":"s"}}`)}, 0)
	s := v.HTTP[0].Summary
	if strings.Contains(s, "Cookie") || strings.Count(s, "é") != 500 {
		t.Fatalf("summary=%q", s)
	}
}

func TestSingleObjectAndArrayPayloadsBothParse(t *testing.T) {
	one := `{"ProcessName":"a.exe","Id":1}`
	arr := `[{"ProcessName":"a.exe","Id":1},{"ProcessName":"b.exe","Id":2}]`
	for typ, c := range map[string]string{"proc": one, "reg": `{"Name":"k","Value":"v"}`, "net": `{"RemoteAddress":"10.0.0.1"}`, "httpdump": `{"Url":"http://a.test"}`} {
		v := enricher(t).Build([]session.Event{ev(1, typ, c)}, 0)
		if len(v.Proc)+len(v.Reg)+len(v.Net)+len(v.HTTP) != 1 {
			t.Errorf("%s single object: %+v", typ, v)
		}
	}
	v := enricher(t).Build([]session.Event{ev(1, "proc", arr)}, 0)
	if len(v.Proc) != 2 || v.Proc[0].Fields[0].Value != "b.exe" { // newest first
		t.Fatalf("proc=%+v", v.Proc)
	}
	v = enricher(t).Build([]session.Event{ev(1, "proctree", `[]`), ev(2, "proctree", `{"name":"solo","pid":3}`)}, 0)
	if len(v.Tree) != 1 || v.Tree[0].Name != "solo" {
		t.Fatalf("tree=%+v", v.Tree)
	}
}

func TestUntilCutoffHidesLaterEvents(t *testing.T) {
	evs := []session.Event{
		ev(1000, "proc", `{"ProcessName":"early.exe"}`),
		ev(9000, "proc", `{"ProcessName":"late.exe"}`),
	}
	v := enricher(t).Build(evs, 5000)
	if len(v.Proc) != 1 || v.Proc[0].At != 0 {
		t.Fatalf("proc=%+v", v.Proc)
	}
	if v.Duration != 8 {
		t.Fatalf("duration must cover the whole session, got %d", v.Duration)
	}
	if full := enricher(t).Build(evs, 0); len(full.Proc) != 2 || full.Proc[0].At != 8 {
		t.Fatalf("full=%+v", full.Proc)
	}
}

func TestNonStringRegistryValue(t *testing.T) {
	v := enricher(t).Build([]session.Event{
		ev(1, "reg", `{"PSPath":"p","Name":"n1","Value":1234567890123}`),
		ev(2, "reg", `{"PSPath":"p","Name":"n2","Value":[1,2,3,4,5,6]}`),
		ev(3, "reg", `{"PSPath":"p","Name":"n3","Value":null}`),
		ev(4, "httpdump", `{"Url":"http://a.test","Body":12345}`),
	}, 0)
	if len(v.Reg) != 3 || len(v.HTTP) != 1 {
		t.Fatalf("v=%+v", v)
	}
	if v.Reg[2].Fields[1].Value != "1234567890123" || v.Reg[1].Fields[1].Value != "[1,2,3,4,5,6]" {
		t.Fatalf("reg=%+v", v.Reg)
	}
}

// A Linux cron drop arrives as a "reg" event with a directory path; showing it
// as "Registry value set" with Name/Value would mislead the analyst.
func TestLinuxAutostartFileIsNotShownAsRegistry(t *testing.T) {
	v := enricher(t).Build([]session.Event{
		ev(1, "reg", `{"PSPath":"/etc/cron.d/","Name":"updater","Value":"* * * * * root sh /tmp/x"}`),
		ev(2, "reg", `{"PSPath":"HKEY_LOCAL_MACHINE\\Software\\Run","Name":"u","Value":"x.exe"}`),
	}, 0)
	if len(v.Reg) != 2 {
		t.Fatalf("v=%+v", v.Reg)
	}
	var lin, win Card
	for _, c := range v.Reg {
		if strings.Contains(c.Summary, "cron.d") {
			lin = c
		} else {
			win = c
		}
	}
	if lin.Title != "Autostart file written" || lin.Fields[0] != (KV{Key: "File", Value: "/etc/cron.d/updater"}) ||
		lin.Fields[1].Value != "* * * * * root sh /tmp/x" {
		t.Errorf("linux card: %+v", lin)
	}
	if win.Title != "Registry value set" {
		t.Errorf("windows card: %+v", win)
	}
}

func TestSummaryKeepsGuestKeyOrder(t *testing.T) {
	v := enricher(t).Build([]session.Event{ev(1, "proc", `{"ProcessName":"a","Id":5,"CommandLine":null}`)}, 0)
	if v.Proc[0].Summary != "ProcessName: a\nId: 5\nCommandLine: \n" {
		t.Fatalf("summary=%q", v.Proc[0].Summary)
	}
}

func TestEmptyAndMalformedEventsDoNotPanic(t *testing.T) {
	e := enricher(t)
	e.Build(nil, 0)
	e.Build([]session.Event{ev(1, "proc", `null`), ev(2, "proc", `"str"`), ev(3, "net", `[1,{"RemoteAddress":"10.0.0.1"}]`), ev(4, "proctree", `[{"childs":5}]`), ev(5, "reg", ``)}, 0)
}

func hasDetail(d []KV, want KV) bool {
	for _, kv := range d {
		if kv == want {
			return true
		}
	}
	return false
}

// The Details dialog showed literal "**Name:**" because Detail was Markdown
// rendered as text. Detail is now labelled rows; no Markdown may leak through.
func TestDetailIsLabelledRowsWithoutMarkdown(t *testing.T) {
	v := enricher(t).Build([]session.Event{
		ev(1000, "proc", `[{"ProcessName":"evil.exe","Id":4242,"Path":"C:\\t\\evil.exe","ParentProcessName":"explorer.exe","ParentProcessId":100,"CommandLine":"evil.exe -x"}]`),
		ev(2000, "reg", `[{"PSPath":"HKCU\\Run","Name":"evil","Value":"C:\\t\\evil.exe"}]`),
		ev(3000, "httpdump", `{"Url":"http://c2.test/","Method":"POST","Body":"x","Headers":{"User-Agent":"m"}}`),
	}, 0)
	if len(v.Proc) != 1 || len(v.Reg) != 1 || len(v.HTTP) != 1 {
		t.Fatalf("v=%+v", v)
	}
	for _, c := range [][]KV{v.Proc[0].Detail, v.Reg[0].Detail, v.HTTP[0].Detail} {
		for _, kv := range c {
			if strings.Contains(kv.Key+kv.Value, "**") {
				t.Fatalf("markdown in detail: %+v", kv)
			}
		}
	}
	if !hasDetail(v.Proc[0].Detail, KV{Key: "PID", Value: "4242"}) || !hasDetail(v.Proc[0].Detail, KV{Key: "Command line", Value: "evil.exe -x"}) {
		t.Fatalf("proc detail=%+v", v.Proc[0].Detail)
	}
	if !hasDetail(v.HTTP[0].Detail, KV{Key: "User-Agent", Value: "m", Group: "Headers"}) {
		t.Fatalf("http detail=%+v", v.HTTP[0].Detail)
	}
}

// #17: a lookup becomes a DNS card with every answer in Details, and a
// hostile Answers value (not a list) does not break the pass.
func TestDNSLookupBecomesACardWithAllAnswers(t *testing.T) {
	v := enricher(t).Build([]session.Event{
		ev(1000, "dns", `{"Name":"c2.evil.test","Type":"A","Rcode":"Success","Answers":["CNAME cdn.example","203.0.113.7"],"Client":"192.168.222.37","Protocol":"udp"}`),
		ev(2000, "dns", `{"Name":"x.test","Type":"TXT","Rcode":"NameError","Answers":{"not":"a list"}}`),
		ev(3000, "dns", `{"Name":"settings-win.data.microsoft.com","Type":"A","Rcode":"Success","Answers":[]}`),
	}, 0)
	if len(v.DNS) != 2 {
		t.Fatalf("dns cards: %+v", v.DNS)
	}
	c := v.DNS[1] // newest first
	if c.Kind != "dns" || c.Title != "DNS lookup" || c.Fields[0].Value != "c2.evil.test" ||
		c.Fields[1].Value != "A · Success" || c.Fields[2].Value != "CNAME cdn.example, 203.0.113.7" {
		t.Fatalf("card: %+v", c)
	}
	var answers []string
	for _, d := range c.Detail {
		if d.Group == "Answers" {
			answers = append(answers, d.Value)
		}
	}
	if len(answers) != 2 || answers[1] != "203.0.113.7" {
		t.Fatalf("detail answers: %v", answers)
	}
	if v.DNS[0].Fields[2].Value != "none" {
		t.Fatalf("hostile answers: %+v", v.DNS[0])
	}
}

// #18: file events become File cards; the download is offered only for
// content the host actually stored (a "drop" with the same hash), and only
// once that drop is inside the replay window.
func TestFileCardsOfferDownloadOnlyForStoredContent(t *testing.T) {
	h := strings.Repeat("ab", 32)
	evs := []session.Event{
		ev(1000, "file", `[{"Action":"created","Path":"C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\upd.lnk","Size":10,"SHA256":"`+h+`"},
			{"Action":"deleted","Path":"C:\\Users\\a\\Desktop\\temp\\sample.exe","Size":5},
			{"Action":"modified","Path":"/tmp/big.bin","Size":99999999,"Note":"larger than 64 MiB: not hashed"}]`),
		ev(3000, "drop", `{"SHA256":"`+h+`","Size":10,"Path":"C:\\upd.lnk"}`),
	}
	v := enricher(t).Build(evs, 0)
	if len(v.File) != 3 {
		t.Fatalf("file cards: %+v", v.File)
	}
	byTitle := map[string]Card{}
	for _, c := range v.File {
		byTitle[c.Title] = c
	}
	created := byTitle["File created"]
	if created.Download != h || created.Fields[2].Value != h || ids(created.Tags) != "T1547.001" {
		t.Fatalf("created: %+v", created)
	}
	if byTitle["File deleted"].Download != "" || len(byTitle["File deleted"].Tags) != 0 {
		t.Fatalf("deleted: %+v", byTitle["File deleted"])
	}
	if f := byTitle["File modified"].Fields[2].Value; !strings.HasPrefix(f, "none (larger than 64 MiB") {
		t.Fatalf("unhashed: %q", f)
	}
	for _, c := range enricher(t).Build(evs, 2000).File {
		if c.Download != "" {
			t.Fatalf("download offered before the drop was stored: %+v", c)
		}
	}
}

// #31: YARA matches join the file card of the same content (field, Details
// rows, the matches) and the verdict: one rule suspicious, two malicious;
// replaying to before the scan shows neither.
func TestYaraMatchesMarkTheFileAndRaiseTheVerdict(t *testing.T) {
	h := strings.Repeat("cd", 32)
	evs := []session.Event{
		ev(1000, "file", `[{"Action":"created","Path":"/home/u/Desktop/temp/loader","Size":10,"SHA256":"`+h+`"}]`),
		ev(2000, "drop", `{"SHA256":"`+h+`","Size":10,"Path":"/home/u/Desktop/temp/loader"}`),
		ev(2100, "yara", `{"SHA256":"`+h+`","Matches":[{"rule":"Mirai_Loader","tags":["linux","botnet"],"description":"Mirai loader strings","author":"x"}]}`),
	}
	v := enricher(t).Build(evs, 0)
	if len(v.File) != 1 || len(v.File[0].Yara) != 1 {
		t.Fatalf("file card: %+v", v.File)
	}
	c := v.File[0]
	last := c.Fields[len(c.Fields)-1]
	if last.Key != "YARA" || last.Value != "Mirai_Loader" || !strings.Contains(c.Summary, "YARA: Mirai_Loader") {
		t.Fatalf("YARA field: %+v %q", c.Fields, c.Summary)
	}
	var row KV
	for _, d := range c.Detail {
		if d.Group == "YARA" {
			row = d
		}
	}
	if row.Key != "Mirai_Loader" || !strings.Contains(row.Value, "Mirai loader strings [linux, botnet]") {
		t.Fatalf("YARA details: %+v", c.Detail)
	}
	if v.Verdict.Level != "suspicious" || !strings.Contains(strings.Join(v.Verdict.Reasons, "\n"), "YARA Mirai_Loader: Mirai loader strings") {
		t.Fatalf("one rule: %+v", v.Verdict)
	}
	evs = append(evs, ev(2200, "yara", `{"SHA256":"`+h+`","Matches":[{"rule":"Mirai_Loader"},{"rule":"Generic_Botnet"}]}`))
	if lv := enricher(t).Build(evs, 0).Verdict.Level; lv != "malicious" {
		t.Fatalf("two rules: %s", lv)
	}
	if b := enricher(t).Build(evs, 2050); len(b.File[0].Yara) != 0 || b.Verdict.Level != "none" {
		t.Fatalf("before the scan: %+v %+v", b.File[0], b.Verdict)
	}
}

// Real lab run: AsyncRAT scored "none 0" although the analyst's CAPE rule
// matched the submitted .exe, because only guest drops were scanned and
// only "file" cards carried YARA. The host's "samplefile" event gives the
// sample its own card (downloadable, with the match), and one family rule
// alone makes the run malicious.
func TestSampleItselfMatchingAFamilyRuleIsMalicious(t *testing.T) {
	h := strings.Repeat("ab", 32)
	evs := []session.Event{
		ev(1000, "sample", `{"name":"asyncrat.zip","sha256":"`+strings.Repeat("01", 32)+`","files":[]}`),
		ev(1100, "samplefile", `{"Path":"asyncrat.exe","SHA256":"`+h+`","Size":65536}`),
		ev(1200, "yara", `{"SHA256":"`+h+`","Matches":[{"rule":"AsyncRAT_kingrat","description":"AsyncRAT Payload","family":"AsyncRAT"}]}`),
	}
	v := enricher(t).Build(evs, 0)
	if len(v.File) != 1 {
		t.Fatalf("file cards: %+v", v.File)
	}
	c := v.File[0]
	if c.Title != TitleSampleFile || c.Download != h || len(c.Yara) != 1 || c.Fields[0].Value != "asyncrat.exe" || c.Fields[2].Value != h {
		t.Fatalf("sample card: %+v", c)
	}
	if v.Verdict.Level != "malicious" || !strings.Contains(strings.Join(v.Verdict.Reasons, "\n"), "YARA AsyncRAT_kingrat (AsyncRAT family)") {
		t.Fatalf("verdict: %+v", v.Verdict)
	}
	// The same rule without a family (an older event, a generic rule) stays
	// one generic match: suspicious, not malicious.
	evs[2] = ev(1200, "yara", `{"SHA256":"`+h+`","Matches":[{"rule":"AsyncRAT_kingrat"}]}`)
	if lv := enricher(t).Build(evs, 0).Verdict.Level; lv != "suspicious" {
		t.Fatalf("generic rule: %s", lv)
	}
}

// A process memory dump (agent upload as a drop, then a guest "memdump"
// event) gets a card that YARA joins by the HOST's hash: a family match in
// the unpacked image is malicious. The event is guest-written, so a hash
// that is not 64 hex picks up nothing, bad numbers show "?", an unknown
// reason is "unknown" and long strings are cut.
func TestMemoryDumpMatchingAFamilyRuleIsMalicious(t *testing.T) {
	h := strings.Repeat("ef", 32)
	evs := []session.Event{
		ev(1000, "drop", `{"SHA256":"`+h+`","Size":123456,"Path":"memory:5472:asyncrat.exe"}`),
		ev(1001, "memdump", `{"Process":"asyncrat.exe","PID":5472,"Path":"C:\\Users\\u\\Desktop\\temp\\asyncrat.exe","SHA256":"`+h+`","Size":123456,"Regions":17,"Reason":"exit"}`),
		ev(1100, "yara", `{"SHA256":"`+h+`","Matches":[{"rule":"AsyncRAT_kingrat","family":"AsyncRAT"}]}`),
		ev(1200, "memdump", `{"Process":"`+strings.Repeat("x", 5000)+`","PID":"1; rm","SHA256":"`+strings.ToUpper(h)+`","Size":-1,"Regions":{},"Reason":"<script>"}`),
	}
	v := enricher(t).Build(evs, 0)
	if len(v.File) != 2 {
		t.Fatalf("file cards: %+v", v.File)
	}
	forged, real := v.File[0], v.File[1] // newest first
	if real.Title != TitleMemdump || real.Download != h || len(real.Yara) != 1 ||
		real.Fields[0].Value != "asyncrat.exe (5472)" || real.Fields[1].Value != "123456 bytes, 17 regions" {
		t.Fatalf("dump card: %+v", real)
	}
	if v.Verdict.Level != "malicious" {
		t.Fatalf("verdict: %+v", v.Verdict)
	}
	if forged.Download != "" || len(forged.Yara) != 0 || forged.Fields[2].Value != "none" ||
		forged.Fields[0].Value != strings.Repeat("x", cardValueMax)+" (?)" || forged.Fields[1].Value != "? bytes, ? regions" {
		t.Fatalf("hostile dump card: %+v", forged.Fields)
	}
	for _, d := range forged.Detail {
		if len(d.Value) > guestStrMax+40 || d.Key == "Reason" && d.Value != "unknown (unknown)" {
			t.Fatalf("hostile detail %s = %q", d.Key, trunc(d.Value, 80))
		}
	}
}

// #30: Suricata alerts, recorded after the run, are placed at their packet
// time (lane order, replay, duration) and weigh by severity: a severity-1
// rule alone is malicious, a policy (severity 3) one is not even suspicious.
func TestIDSAlertsArePlacedAtTheirPacketTime(t *testing.T) {
	evs := []session.Event{
		ev(1000, "proc", `[{"Pid":10,"Name":"sh"}]`),
		ev(9000, "proc", `[{"Pid":11,"Name":"curl"}]`),
		ev(60000, "ids", `{"Alerts":[
			{"TS":3000,"SID":2,"Signature":"ET POLICY curl UA","Category":"Potential Corporate Privacy Violation","Severity":3,"Proto":"TCP","AppProto":"http","Src":"192.168.222.10:40000","Dst":"203.0.113.8:80"},
			{"TS":7000,"SID":1,"Signature":"ET MALWARE Loader CnC Checkin","Category":"A Network Trojan was detected","Severity":1,"Proto":"TCP","AppProto":"http","Src":"192.168.222.10:40001","Dst":"203.0.113.8:80","Host":"gate.example","URL":"/gate.php"},
			{"TS":7500,"SID":1,"Signature":"ET MALWARE Loader CnC Checkin","Severity":1}]}`),
	}
	v := enricher(t).Build(evs, 0)
	if v.Duration != 8 {
		t.Fatalf("duration stretched by the post-run event: %d", v.Duration)
	}
	if len(v.IDS) != 3 || v.IDS[0].At != 6 || v.IDS[1].At != 6 || v.IDS[2].At != 2 || v.IDS[1].Title != "ET MALWARE Loader CnC Checkin" {
		t.Fatalf("lane: %+v", v.IDS)
	}
	if f := v.IDS[1].Fields[2].Value; f != "192.168.222.10:40001 → gate.example (203.0.113.8:80)" {
		t.Fatalf("flow: %q", f)
	}
	if v.Verdict.Level != "malicious" || v.Verdict.Score != scoreMalicious+1 ||
		!strings.Contains(strings.Join(v.Verdict.Reasons, "\n"), "Suricata ET MALWARE Loader CnC Checkin (sid 1, severity 1)") {
		t.Fatalf("verdict: %+v", v.Verdict)
	}
	early := enricher(t).Build(evs, 5000)
	if len(early.IDS) != 1 || early.IDS[0].Title != "ET POLICY curl UA" || early.Verdict.Level != "none" {
		t.Fatalf("replay to 5 s: %+v %+v", early.IDS, early.Verdict)
	}
}

// #33: capa's capabilities join the file card of that content at any
// replay position, without stretching the session or moving the verdict.
func TestCapaCapabilitiesDescribeTheFileNotTheRun(t *testing.T) {
	h := strings.Repeat("ef", 32)
	evs := []session.Event{
		ev(1000, "file", `[{"Action":"created","Path":"/tmp/x.elf","Size":10,"SHA256":"`+h+`"}]`),
		ev(4000, "proc", `[{"Pid":1,"Name":"sh"}]`),
		ev(90000, "capa", `{"SHA256":"`+h+`","Capabilities":[{"name":"get hostname","namespace":"host-interaction/os/hostname","mbc":["C0001 Discovery::Hostname"]},{"name":"encrypt data using RC4 PRGA","attack":["T1027 Obfuscated Files or Information"]}]}`),
	}
	for _, until := range []int64{0, 2000} {
		v := enricher(t).Build(evs, until)
		if v.Duration != 3 || len(v.File) != 1 || len(v.File[0].Capa) != 2 {
			t.Fatalf("until %d: duration %d, files %+v", until, v.Duration, v.File)
		}
		c := v.File[0]
		if f := c.Fields[len(c.Fields)-1]; f.Key != "Can" || f.Value != "2: get hostname, encrypt data using RC4 PRGA" {
			t.Fatalf("field: %+v", f)
		}
		var rows []string
		for _, d := range c.Detail {
			if strings.HasPrefix(d.Group, "Capabilities (capa") {
				rows = append(rows, d.Key+"="+d.Value)
			}
		}
		if strings.Join(rows, "|") != "get hostname=C0001 Discovery::Hostname|encrypt data using RC4 PRGA=T1027 Obfuscated Files or Information" {
			t.Fatalf("details: %v", rows)
		}
		if v.Verdict.Level != "none" || len(c.Tags) != 0 {
			t.Fatalf("static capability moved the verdict: %+v %+v", v.Verdict, c.Tags)
		}
	}
}
