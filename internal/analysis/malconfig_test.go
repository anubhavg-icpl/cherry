package analysis

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/anubhavg-icpl/cherry/internal/malcfg"
	"github.com/anubhavg-icpl/cherry/internal/session"
)

func yes() *bool { b := true; return &b }
func no() *bool  { b := false; return &b }

// cfgEvent is a host-written "malconfig" event for c.
func cfgEvent(t *testing.T, ts int64, c malcfg.Config) session.Event {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return session.Event{TS: ts, Type: malcfg.EventType, Data: b}
}

func remcosConfig() malcfg.Config {
	return malcfg.Config{
		SHA256: strings.Repeat("ab", 32), Family: "Remcos", Source: "SETTINGS resource of the PE file",
		C2: []malcfg.Endpoint{
			{Host: "203.0.113.7", Port: 2404, TLS: yes(), Raw: "203.0.113.7:2404:1"},
			{Host: "c2.example.net", Port: 2405, TLS: no(), Raw: "c2.example.net:2405:0"},
			{Raw: "bad host!:80"},
		},
		Fields: []malcfg.Field{{Key: "Botnet name", Value: "TestBotnet"}, {Key: "Mutex", Value: "Rmc-TEST01"}, {Key: "License", Value: "L"}},
	}
}

// #39: a configuration the host extracted is its own lane, with the family
// and the C2 list on the card face, every value in the Details rows, and the
// parsed servers in Card.Config for the exports.
func TestConfigEventIsACardInTheConfigLane(t *testing.T) {
	v := enricher(t).Build([]session.Event{
		ev(1000, "proc", `[{"Id":1,"ProcessName":"a.exe"}]`),
		cfgEvent(t, 5000, remcosConfig()),
	}, 0)
	if len(v.Config) != 1 {
		t.Fatalf("config cards = %+v", v.Config)
	}
	c := v.Config[0]
	if c.Kind != "config" || c.Title != TitleConfig || c.At != 4 || c.Tags == nil || len(c.Tags) != 0 || c.Download != "" {
		t.Errorf("card = %+v", c)
	}
	want := []KV{
		{Key: "Family", Value: "Remcos"},
		{Key: "C2 servers", Value: "203.0.113.7:2404 (TLS), c2.example.net:2405 (no TLS), bad host!:80"},
		{Key: "Botnet name", Value: "TestBotnet"},
		{Key: "Mutex", Value: "Rmc-TEST01"},
	}
	if len(c.Fields) != len(want) {
		t.Fatalf("fields = %+v", c.Fields)
	}
	for i, kv := range want {
		if c.Fields[i] != kv {
			t.Errorf("field %d = %+v, want %+v", i, c.Fields[i], kv)
		}
	}
	rows := map[string]string{}
	for _, kv := range c.Detail {
		rows[kv.Group+"/"+kv.Key] = kv.Value
	}
	for k, want := range map[string]string{
		"/Family": "Remcos", "/Found in": "SETTINGS resource of the PE file", "/SHA-256": strings.Repeat("ab", 32),
		"C2 servers/Server 1": "203.0.113.7:2404 (TLS)", "C2 servers/Server 2": "c2.example.net:2405 (no TLS)", "C2 servers/Server 3": "bad host!:80",
		"Configuration/Botnet name": "TestBotnet", "Configuration/License": "L",
	} {
		if rows[k] != want {
			t.Errorf("detail %q = %q, want %q", k, rows[k], want)
		}
	}
	if !strings.Contains(c.Summary, "(Remcos)") || !strings.Contains(c.Summary, "C2 servers: 203.0.113.7:2404 (TLS)") || !strings.Contains(c.Summary, "Mutex: Rmc-TEST01\n") {
		t.Errorf("summary = %q", c.Summary)
	}
	// The exports read this, never the rows; the unparsed entry is not in it.
	if c.Config == nil || c.Config.Family != "Remcos" || len(c.Config.C2) != 2 {
		t.Fatalf("Config = %+v", c.Config)
	}
	s0, s1 := c.Config.C2[0], c.Config.C2[1]
	if s0.Host != "203.0.113.7" || s0.Port != 2404 || s0.TLS == nil || !*s0.TLS ||
		s1.Host != "c2.example.net" || s1.Port != 2405 || s1.TLS == nil || *s1.TLS {
		t.Errorf("servers = %+v, %+v", s0, s1)
	}
}

// Finding a configuration must not move the verdict: it has no ATT&CK tags
// and no weight (malconfig.go), so a run with only one stays "none".
func TestConfigScoresNothingAndTagsNothing(t *testing.T) {
	v := enricher(t).Build([]session.Event{cfgEvent(t, 1000, remcosConfig())}, 0)
	if v.Verdict.Level != "none" || v.Verdict.Score != 0 || len(v.Verdict.Reasons) != 0 {
		t.Fatalf("verdict %+v", v.Verdict)
	}
	for _, col := range v.Matrix { // every tactic is listed, none with a technique
		if len(col.Techniques) != 0 {
			t.Fatalf("matrix column %+v", col)
		}
	}
	if len(v.Proc)+len(v.Reg)+len(v.Net)+len(v.HTTP)+len(v.DNS)+len(v.File)+len(v.IDS) != 0 {
		t.Fatalf("the event leaked into another lane: %+v", v)
	}
}

// The lane is never null in the JSON the UI and the report read.
func TestConfigLaneIsAnEmptyListNotNull(t *testing.T) {
	for name, evs := range map[string][]session.Event{"no events": nil, "events without one": {ev(1000, "proc", `[{"Id":1}]`)}} {
		b, err := json.Marshal(enricher(t).Build(evs, 0))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `"config":[]`) {
			t.Errorf("%s: view JSON has no empty config lane: %.200s", name, b)
		}
	}
}

// Replay: the card appears when the host recorded the configuration, like
// every other card, and the newest comes first.
func TestConfigCardsFollowTheReplayPositionNewestFirst(t *testing.T) {
	a, b := remcosConfig(), remcosConfig()
	b.Family = "OtherRat"
	evs := []session.Event{ev(1000, "proc", `[{"Id":1}]`), cfgEvent(t, 3000, a), cfgEvent(t, 9000, b)}
	if v := enricher(t).Build(evs, 2000); len(v.Config) != 0 {
		t.Errorf("replay to 2 s shows %+v", v.Config)
	}
	if v := enricher(t).Build(evs, 5000); len(v.Config) != 1 || v.Config[0].Config.Family != "Remcos" {
		t.Errorf("replay to 5 s shows %+v", v.Config)
	}
	v := enricher(t).Build(evs, 0)
	if len(v.Config) != 2 || v.Config[0].Config.Family != "OtherRat" || v.Config[1].Config.Family != "Remcos" {
		t.Errorf("full view shows %+v", v.Config)
	}
}

// The event is the sample's bytes read by the host: whatever it holds, the
// card stays small, and an entry that is not host:port is shown as text
// but is not in the structured list the exports read.
func TestHostileConfigEventIsBounded(t *testing.T) {
	c := malcfg.Config{SHA256: "not a hash", Family: strings.Repeat("F", 5000), Source: strings.Repeat("s", 5000)}
	for i := 0; i < 500; i++ {
		c.C2 = append(c.C2, malcfg.Endpoint{Host: "h" + strconv.Itoa(i) + ".example.net", Port: 80, Raw: strings.Repeat("r", 5000)})
		c.Fields = append(c.Fields, malcfg.Field{Key: strings.Repeat("k", 5000), Value: strings.Repeat("v", 5000)})
	}
	v := enricher(t).Build([]session.Event{cfgEvent(t, 1000, c)}, 0)
	if len(v.Config) != 1 {
		t.Fatalf("cards = %d", len(v.Config))
	}
	card := v.Config[0]
	if len(card.Config.C2) != maxConfigC2 {
		t.Errorf("structured servers = %d, want %d", len(card.Config.C2), maxConfigC2)
	}
	for _, kv := range card.Fields {
		if len([]rune(kv.Value)) > cardValueMax+3 || len([]rune(kv.Key)) > maxConfigKey+3 {
			t.Errorf("card field %q is %d runes", kv.Key, len(kv.Value))
		}
	}
	servers, rows := 0, 0
	for _, kv := range card.Detail {
		if len([]rune(kv.Value)) > guestStrMax+3 {
			t.Errorf("detail %q is %d runes", kv.Key, len([]rune(kv.Value)))
		}
		switch kv.Group {
		case "C2 servers":
			servers++
		case "Configuration":
			rows++
		}
		if kv.Key == "SHA-256" && kv.Value != "unknown" {
			t.Errorf("an invalid hash was shown as %q", kv.Value)
		}
	}
	if servers != maxConfigC2 || rows != maxConfigFields {
		t.Errorf("rows: %d servers, %d fields", servers, rows)
	}
	if len([]rune(card.Config.Family)) > cardValueMax+3 {
		t.Errorf("family is %d runes", len([]rune(card.Config.Family)))
	}
}

// A port the extractor did not validate cannot reach the structured list.
func TestStructuredServersNeedAHostAndAValidPort(t *testing.T) {
	c := malcfg.Config{Family: "Remcos", C2: []malcfg.Endpoint{
		{Host: "ok.example.net", Port: 1, Raw: "a"}, {Host: "ok2.example.net", Port: 65535, Raw: "b"},
		{Host: "zero.example.net", Port: 0, Raw: "c"}, {Host: "big.example.net", Port: 65536, Raw: "d"},
		{Host: "", Port: 80, Raw: "e"}, {Host: "neg.example.net", Port: -1, Raw: "f"},
	}}
	v := enricher(t).Build([]session.Event{cfgEvent(t, 1000, c)}, 0)
	var got []string
	for _, s := range v.Config[0].Config.C2 {
		got = append(got, s.Host)
	}
	if strings.Join(got, ",") != "ok.example.net,ok2.example.net" {
		t.Fatalf("structured servers = %v", got)
	}
}

func TestConfigEventThatIsNotAConfigurationMakesNoCard(t *testing.T) {
	for name, data := range map[string]string{
		"no family": `{"Family":"","C2":[]}`, "blank family": `{"Family":"  "}`, "empty object": `{}`,
		"an array": `[{"Family":"Remcos"}]`, "a string": `"Remcos"`, "wrong types": `{"Family":"Remcos","C2":"x"}`,
	} {
		v := enricher(t).Build([]session.Event{ev(1000, "malconfig", data)}, 0)
		if len(v.Config) != 0 {
			t.Errorf("%s: cards = %+v", name, v.Config)
		}
	}
}
