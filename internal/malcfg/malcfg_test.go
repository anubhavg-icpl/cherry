package malcfg

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// A memory dump is up to 32 MiB of anything: reading it for every family on
// every drop would make each drop cost an extractor per family. Only a family
// YARA named is looked for there; a PE file is cheap and always tried.
func TestRunReadsADumpOnlyForTheFamilyYaraNamed(t *testing.T) {
	dump := dumpMapped(remcosPE(true, testBlob(t)), 0x2000)
	if got, errs := Run(dump, nil); len(got) != 0 || len(errs) != 0 {
		t.Fatalf("a dump nobody named: %+v %v", got, errs)
	}
	if got, _ := Run(dump, []string{"Emotet"}); len(got) != 0 {
		t.Fatalf("a dump named as another family: %+v", got)
	}
	got, errs := Run(dump, []string{"Remcos"})
	if len(errs) != 0 || len(got) != 1 || got[0].Family != "Remcos" {
		t.Fatalf("a dump YARA named Remcos: %+v %v", got, errs)
	}
}

func TestRunTriesEveryExtractorOnAPEFileWithoutAYaraName(t *testing.T) {
	pe := remcosPE(false, testBlob(t))
	got, _ := Run(pe.File, nil)
	if len(got) != 1 || got[0].Family != "Remcos" || !reflect.DeepEqual(got[0].C2, wantC2) {
		t.Fatalf("got %+v", got)
	}
}

// YARA names the family as the rule's family (CAPE's cape_type, "Remcos") or
// only as the rule name ("MALWARE_Win_REMCOS"): both must enable the
// extractor, in any case.
func TestYaraNamesMatchByFamilyOrRuleNameInAnyCase(t *testing.T) {
	for _, tc := range []struct {
		names []string
		want  bool
	}{
		{[]string{"Remcos"}, true},
		{[]string{"MALWARE_Win_REMCOS"}, true},
		{[]string{"Other", "remcos_rat_v4"}, true},
		{[]string{"Emotet", "Generic_Packer"}, false},
		{nil, false},
		{[]string{""}, false},
	} {
		if got := remcos.named(tc.names); got != tc.want {
			t.Errorf("named(%q) = %v, want %v", tc.names, got, tc.want)
		}
	}
}

// A bug in one family's parser must cost that family's card, not the
// goroutine that runs the scan hook (the host's request path for a drop).
func TestRunSurvivesAnExtractorThatPanics(t *testing.T) {
	boom := Extractor{Family: "Boom", Names: []string{"boom"}, Extract: func([]byte, bool) []Config { panic("parser bug") }}
	ok := Extractor{Family: "Fine", Names: []string{"fine"}, Extract: func([]byte, bool) []Config { return []Config{{Source: "x"}} }}
	pe := remcosPE(false, testBlob(t)).File
	got, errs := run([]Extractor{boom, ok}, pe, nil)
	if len(got) != 1 || got[0].Family != "Fine" {
		t.Errorf("configurations = %+v", got)
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "Boom") || !strings.Contains(errs[0].Error(), "parser bug") {
		t.Errorf("errors = %v", errs)
	}
}

// The registry sets Family and never lets a nil slice reach the event:
// analysis and the exports range over them, and "null" in a stored event
// is a contract change for every reader.
func TestRunNamesTheFamilyAndNeverReturnsNullLists(t *testing.T) {
	x := Extractor{Family: "Fam", Names: []string{"fam"}, Extract: func([]byte, bool) []Config {
		out := make([]Config, 3*maxConfigs)
		for i := range out {
			out[i].Family = "SetByTheExtractor"
		}
		return out
	}}
	got, _ := run([]Extractor{x}, remcosPE(false, testBlob(t)).File, nil)
	if len(got) != maxConfigs {
		t.Fatalf("configurations = %d, want the cap %d", len(got), maxConfigs)
	}
	for _, c := range got {
		if c.Family != "Fam" || c.C2 == nil || c.Fields == nil {
			t.Fatalf("config = %+v", c)
		}
	}
}

func TestRunIgnoresEmptyAndOversizedInput(t *testing.T) {
	called := false
	x := Extractor{Family: "F", Names: []string{"f"}, Extract: func([]byte, bool) []Config { called = true; return nil }}
	run([]Extractor{x}, nil, []string{"f"})
	run([]Extractor{x}, make([]byte, MaxInput+1), []string{"f"})
	if called {
		t.Fatal("an extractor ran on empty or oversized input")
	}
}

// The event is the wire contract between this package, analysis and export;
// the keys are what those read. A rename here must fail a test, not only
// silently empty the card.
func TestConfigJSONShape(t *testing.T) {
	c := Config{SHA256: strings.Repeat("a", 64), Family: "Remcos", Source: "s",
		C2: []Endpoint{{"h.example.net", 2404, boolp(true), "h.example.net:2404:1"}, {Raw: "x"}}, Fields: []Field{{"Mutex", "m"}}}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"SHA256":"` + strings.Repeat("a", 64) + `","Family":"Remcos","Source":"s",` +
		`"C2":[{"Host":"h.example.net","Port":2404,"TLS":true,"Raw":"h.example.net:2404:1"},{"Host":"","Port":0,"Raw":"x"}],` +
		`"Fields":[{"Key":"Mutex","Value":"m"}]}`
	if string(b) != want {
		t.Fatalf("json:\n got %s\nwant %s", b, want)
	}
}

func TestFamiliesListsTheRegistry(t *testing.T) {
	if got := Families(); !reflect.DeepEqual(got, []string{"Remcos"}) {
		t.Fatalf("Families() = %v", got)
	}
}

var errTest = errors.New("test")
