package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/anubhavg-icpl/cherry/internal/analysis"
	"github.com/anubhavg-icpl/cherry/internal/export"
	"github.com/anubhavg-icpl/cherry/internal/session"
)

type viewBuilder struct{ v analysis.View }

func (b viewBuilder) Build(events []session.Event, _ int64) analysis.View {
	v := b.v
	for _, ev := range events {
		if ev.Type == "sample" {
			v.Sample = ev.Data
		}
	}
	return v
}

const (
	hostile     = `<script>alert(1)</script>`
	hostileName = `<img src=x onerror=alert(3)>.zip` // base name: no slash
)

func reportEnv(t *testing.T) (*env, string, []byte) {
	t.Helper()
	e := newEnv(t, fakeAI{})
	e.srv.d.Builder = viewBuilder{analysis.View{
		Duration: 12,
		Proc: []analysis.Card{{Kind: "proc", Title: "Process started", At: 3,
			Detail: []analysis.KV{{Key: "Command line", Value: hostile + strings.Repeat("x", 500)}},
			Tags:   []analysis.Tag{{ID: "T1059.001", Name: "PowerShell", Why: "command line: " + hostile}}}},
		Tree: []analysis.ProcNode{{Name: `"><img src=x onerror=alert(2)>`, PID: "7", Depth: 1, Level: "malicious", Score: 5,
			Tags:     []analysis.Tag{{ID: "T1685", Name: "Disable or Modify Tools", Why: "command line: " + hostile}},
			Families: []string{"Remcos<svg onload=alert(4)>"}}},
		Verdict: analysis.Verdict{Level: "suspicious", Score: 2, Reasons: []string{"T1059.001 PowerShell: " + hostile}},
	}}
	payload := []byte("PK not really a zip " + hostile)
	rec := e.do(upload(t, "win11", hostileName, payload))
	if rec.Code != 200 {
		t.Fatalf("run: %d %s", rec.Code, rec.Body)
	}
	var resp struct{ Session string }
	json.Unmarshal(rec.Body.Bytes(), &resp)
	return e, resp.Session, payload
}

// #21: the JSON report is the whole analysis plus the sample's hashes,
// recorded by the host when the run started.
func TestJSONReportCarriesSampleHashesAndAnalysis(t *testing.T) {
	e, id, payload := reportEnv(t)
	rec := e.do(httptest.NewRequest("GET", "/api/sessions/"+id+"/report?format=json", nil))
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Disposition"), "cherry-"+id+".json") {
		t.Fatalf("json: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	var rep struct {
		Format  int `json:"cherry_report"`
		Session string
		Sample  struct{ Name, SHA256 string }
		Verdict analysis.Verdict
		Proc    []analysis.Card
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	if rep.Format != reportFormat || rep.Session != id || rep.Sample.SHA256 != hex.EncodeToString(sum[:]) ||
		rep.Sample.Name != hostileName || rep.Verdict.Level != "suspicious" || len(rep.Proc) != 1 {
		t.Fatalf("report: %+v", rep)
	}
}

// The HTML report is opened from disk in the analyst's browser: guest values
// must come out escaped, and its CSP must forbid every script and fetch.
func TestHTMLReportEscapesGuestValuesAndForbidsScript(t *testing.T) {
	e, id, payload := reportEnv(t)
	rec := e.do(httptest.NewRequest("GET", "/api/sessions/"+id+"/report?format=html", nil))
	body := rec.Body.String()
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("html: %d %s", rec.Code, body)
	}
	for _, bad := range []string{"<script>", "<img", "<svg"} {
		if strings.Contains(body, bad) {
			t.Fatalf("unescaped guest value %q in report", bad)
		}
	}
	sum := sha256.Sum256(payload)
	for _, want := range []string{"&lt;script&gt;alert(1)&lt;/script&gt;", hex.EncodeToString(sum[:]), "Suspicious activity",
		"T1059.001 PowerShell", strings.Repeat("x", 500),
		// the tree node's threat marks (analysis/proctags.go)
		`<b class="lvl malicious">malicious</b>`, `title="Disable or Modify Tools: command line: &lt;script&gt;`, ">T1685</span>", "Remcos&lt;svg onload=alert(4)&gt;</span>", `content="default-src 'none'; style-src 'unsafe-inline'`} {
		if !strings.Contains(body, want) {
			t.Errorf("report is missing %q", want)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.HasPrefix(csp, "default-src 'none'") || strings.Contains(csp, "script-src") {
		t.Fatalf("csp %q", csp)
	}
}

func TestReportRefusesBadFormatsAndEmptySessions(t *testing.T) {
	e, id, _ := reportEnv(t)
	for path, code := range map[string]int{
		"/api/sessions/" + id + "/report?format=pdf":                            400,
		"/api/sessions/" + id + "/report":                                       400,
		"/api/sessions/00000000-0000-0000-0000-000000000000/report?format=json": 404,
		"/api/sessions/zzzzzzzz-0000-0000-0000-000000000000/report?format=html": 400,
	} {
		if rec := e.do(httptest.NewRequest("GET", path, nil)); rec.Code != code {
			t.Errorf("%s: %d, want %d (%s)", path, rec.Code, code, bytes.TrimSpace(rec.Body.Bytes()))
		}
	}
}

// #19: a URL run's report names the URL (escaped) instead of file hashes.
func TestReportOfAURLRunShowsTheURL(t *testing.T) {
	e := newEnv(t, fakeAI{})
	e.srv.d.Builder = viewBuilder{}
	rec := e.do(urlRun(t, "win11", "https://phish.example/a?x=%3Cb%3E&y=1"))
	var run struct{ Session string }
	json.Unmarshal(rec.Body.Bytes(), &run)
	body := e.do(httptest.NewRequest("GET", "/api/sessions/"+run.Session+"/report?format=html", nil)).Body.String()
	if !strings.Contains(body, "https://phish.example/a?x=%3Cb%3E&amp;y=1") || !strings.Contains(body, "A URL run") || strings.Contains(body, "SHA-256</th>") {
		t.Fatalf("report:\n%s", body)
	}
}

// #35: the threat-intel exports download as JSON attachments carrying the
// uploaded sample's hash (as the host computed it) and the techniques.
func TestSTIXAndMISPExportsDownload(t *testing.T) {
	e, id, payload := reportEnv(t)
	sum := sha256.Sum256(payload)
	h := hex.EncodeToString(sum[:])
	for format, want := range map[string][]string{
		"stix": {`"type": "bundle"`, `[file:hashes.'SHA-256' = '` + h + `']`, `"external_id": "T1059.001"`},
		"misp": {`"Event"`, `|` + h + `"`, `misp-galaxy:mitre-attack-pattern=\"PowerShell - T1059.001\"`},
	} {
		rec := e.do(httptest.NewRequest("GET", "/api/sessions/"+id+"/report?format="+format, nil))
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" ||
			rec.Header().Get("Content-Disposition") != `attachment; filename="cherry-`+id+`.`+format+`.json"` || !json.Valid(rec.Body.Bytes()) {
			t.Fatalf("%s: %d %v", format, rec.Code, rec.Header())
		}
		for _, w := range want {
			if !strings.Contains(rec.Body.String(), w) {
				t.Errorf("%s lacks %s", format, w)
			}
		}
	}
}

// iocEnv: a session whose view holds one IOC of each network kind next to
// a private address that must never be listed.
func iocEnv(t *testing.T) (*env, string) {
	t.Helper()
	e, id, _ := reportEnv(t)
	kv := func(k, v string) []analysis.KV { return []analysis.KV{{Key: k, Value: v}} }
	b := e.srv.d.Builder.(viewBuilder)
	b.v.Net = []analysis.Card{{Detail: kv("Remote address", "93.184.215.14")}, {Detail: kv("Remote address", "192.168.122.7")}}
	b.v.DNS = []analysis.Card{{Detail: kv("Name", "c2.evil.example")}}
	b.v.HTTP = []analysis.Card{{Detail: kv("URL", "http://c2.evil.example/gate.php?id=1")}}
	e.srv.d.Builder = b
	return e, id
}

// The IOCs tab must list exactly what the STIX/MISP exports carry: a
// second extraction in the endpoint would drift (e.g. let the sandbox's
// own private addresses through).
func TestIOCEndpointListsWhatTheExportsDoAndNoPrivateAddress(t *testing.T) {
	e, id := iocEnv(t)
	rec := e.do(httptest.NewRequest("GET", "/api/sessions/"+id+"/iocs", nil))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("iocs: %d %s", rec.Code, rec.Body)
	}
	var got IOCList
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	events, _ := e.st.Load(id)
	want := export.Collect(e.srv.d.Builder.Build(events, 0))
	values := func(in []IOCValue) []string {
		out := []string{}
		for _, v := range in {
			out = append(out, v.Value)
		}
		return out
	}
	if !slices.Equal(values(got.IPs), want.IPs) || !slices.Equal(values(got.Domains), want.Domains) || !slices.Equal(values(got.URLs), want.URLs) ||
		len(got.Files) != len(want.Files) || len(got.Files) == 0 || got.Files[0].SHA256 != want.Files[0].SHA256 || got.Files[0].Name != hostileName {
		t.Fatalf("endpoint %+v\nexport.Collect %+v", got, want)
	}
	if !slices.Equal(values(got.IPs), []string{"93.184.215.14"}) || strings.Contains(rec.Body.String(), "192.168.122.7") ||
		!slices.Equal(values(got.Domains), []string{"c2.evil.example"}) || !slices.Equal(values(got.URLs), []string{"http://c2.evil.example/gate.php?id=1"}) {
		t.Fatalf("iocs %+v", got)
	}
	if got.IPs[0].Defanged != "93[.]184[.]215[.]14" || got.URLs[0].Defanged != "hxxp://c2[.]evil[.]example/gate.php?id=1" {
		t.Fatalf("defanged: %+v %+v", got.IPs, got.URLs)
	}
}

func TestIOCEndpointRefusesUnknownSessionsAndBadIDs(t *testing.T) {
	e, _ := iocEnv(t)
	for path, code := range map[string]int{
		"/api/sessions/00000000-0000-0000-0000-000000000000/iocs": 404,
		"/api/sessions/zzzzzzzz-0000-0000-0000-000000000000/iocs": 400,
	} {
		if rec := e.do(httptest.NewRequest("GET", path, nil)); rec.Code != code {
			t.Errorf("%s: %d, want %d (%s)", path, rec.Code, code, bytes.TrimSpace(rec.Body.Bytes()))
		}
	}
}

// Reports get mailed and pasted into tickets: their IOCs must be inert
// there (no clickable URL, no auto-linked domain).
func TestHTMLReportListsIOCsDefanged(t *testing.T) {
	e, id := iocEnv(t)
	body := e.do(httptest.NewRequest("GET", "/api/sessions/"+id+"/report?format=html", nil)).Body.String()
	// The activity lanes below keep the raw evidence; only the IOC section,
	// the part analysts copy out, is checked.
	_, sec, _ := strings.Cut(body, "<h2>Indicators of compromise</h2>")
	sec, _, _ = strings.Cut(sec, "<h2>")
	for _, want := range []string{"93[.]184[.]215[.]14", "c2[.]evil[.]example", "hxxp://c2[.]evil[.]example/gate.php?id=1"} {
		if !strings.Contains(sec, want) {
			t.Errorf("IOC section lacks %q:\n%s", want, sec)
		}
	}
	for _, live := range []string{"http://c2.evil.example", "93.184.215.14", "192.168.122.7"} {
		if strings.Contains(sec, live) {
			t.Errorf("IOC section carries %q live", live)
		}
	}
}

// === #39: malware configurations ===

// withConfig adds a configuration card to the env's view: one C2 server only
// the configuration names, one the traffic also reached, one private (never
// listed), and a hostile value in its Details.
func withConfig(e *env) {
	b := e.srv.d.Builder.(viewBuilder)
	tls := true
	b.v.Config = []analysis.Card{{
		Kind: "config", Title: analysis.TitleConfig, At: 5,
		Fields: []analysis.KV{{Key: "Family", Value: "Remcos"}},
		Detail: []analysis.KV{
			{Key: "Family", Value: "Remcos"},
			{Key: "Server 1", Value: "93.184.216.34:2404 (TLS)", Group: "C2 servers"},
			{Key: "Mutex", Value: hostile, Group: "Configuration"},
		},
		Config: &analysis.ConfigInfo{Family: "Remcos", C2: []analysis.C2Server{
			{Host: "93.184.216.34", Port: 2404, TLS: &tls},
			{Host: "c2.evil.example", Port: 2405},
			{Host: "192.168.122.7", Port: 2404},
		}},
	}}
	e.srv.d.Builder = b
}

// The IOCs tab says which indicators a configuration named, and still lists
// exactly what the exports carry.
func TestIOCEndpointNotesTheC2ServersOfAConfiguration(t *testing.T) {
	e, id := iocEnv(t)
	withConfig(e)
	rec := e.do(httptest.NewRequest("GET", "/api/sessions/"+id+"/iocs", nil))
	var got IOCList
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	note := func(in []IOCValue, v string) (string, bool) {
		for _, x := range in {
			if x.Value == v {
				return x.Note, true
			}
		}
		return "", false
	}
	if n, ok := note(got.IPs, "93.184.216.34"); !ok || n != "C2 server in the Remcos configuration (port 2404)" {
		t.Errorf("config-only IP: %q %v", n, ok)
	}
	if n, ok := note(got.Domains, "c2.evil.example"); !ok || n != "C2 server in the Remcos configuration (port 2405)" {
		t.Errorf("observed domain: %q %v", n, ok)
	}
	if n, ok := note(got.IPs, "93.184.215.14"); !ok || n != "" {
		t.Errorf("plain IP: %q %v", n, ok)
	}
	if strings.Contains(rec.Body.String(), "192.168.122.7") {
		t.Error("a private C2 address was listed")
	}
	events, _ := e.st.Load(id)
	want := export.Collect(e.srv.d.Builder.Build(events, 0))
	if len(got.IPs) != len(want.IPs) || len(got.Domains) != len(want.Domains) {
		t.Errorf("endpoint %d IPs %d domains, export %d and %d", len(got.IPs), len(got.Domains), len(want.IPs), len(want.Domains))
	}
}

// The configuration is a lane of the JSON report and a section of the HTML
// one; its values are the sample's bytes, so they stay escaped there, and the
// IOC section carries the note defanged next to the value.
func TestReportsCarryTheConfigurationLane(t *testing.T) {
	e, id := iocEnv(t)
	withConfig(e)
	var rep struct {
		Config []struct {
			Kind   string
			Config struct {
				Family string
				C2     []struct{ Host string }
			}
		}
	}
	if err := json.Unmarshal(e.do(httptest.NewRequest("GET", "/api/sessions/"+id+"/report?format=json", nil)).Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Config) != 1 || rep.Config[0].Kind != "config" || rep.Config[0].Config.Family != "Remcos" || len(rep.Config[0].Config.C2) != 3 {
		t.Fatalf("json report: %+v", rep.Config)
	}
	body := e.do(httptest.NewRequest("GET", "/api/sessions/"+id+"/report?format=html", nil)).Body.String()
	for _, want := range []string{"<h2>Malware configuration (1)</h2>", "C2 servers: Server 1", "93.184.216.34:2404 (TLS)", "Configuration: Mutex",
		"93[.]184[.]216[.]34</td><td>C2 server in the Remcos configuration (port 2404)"} {
		if !strings.Contains(body, want) {
			t.Errorf("HTML report lacks %q", want)
		}
	}
	if strings.Contains(body, "<script>alert(1)</script>") || !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("a configuration value reached the report unescaped")
	}
}
