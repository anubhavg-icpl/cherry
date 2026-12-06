// labviews_test.go: re-scores saved lab views (View JSON from real runs)
// with the CURRENT rules, for before/after tables when attack.go changes.
//
// Opt-in: CHERRY_LAB_VIEWS=<dir> go test -run TestRescoreLabViews -v ./internal/analysis/
// <dir> holds <name>/view.json per run and, optionally, opt/samples/<name>.json
// (a MalwareBazaar record: "family", mb.vendor_intel["ANY.RUN"][0].verdict).
// A view keeps only cards, not raw events, so cardObj maps each card's
// Detail labels (enrich.go's *Card functions) back to the guest field names
// tagsFor reads; keep the two in step. "N/A" is enrich.go's placeholder for
// a missing value and is dropped.
package analysis

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var detailKeys = map[string]map[string]string{
	"proc": {"Process name": "ProcessName", "PID": "Id", "Path": "Path", "Parent process": "ParentProcessName",
		"Parent PID": "ParentProcessId", "Command line": "CommandLine"},
	"reg": {"Key path": "PSPath", "Name": "Name", "Value": "Value", "File": "PSPath", "Content": "Value"},
	"net": {"Local address": "LocalAddress", "Local port": "LocalPort", "Remote address": "RemoteAddress",
		"Remote port": "RemotePort", "State": "State", "Protocol": "Protocol", "Process": "OwningProcessName",
		"Process ID": "OwningProcess"},
	"dns":  {"Name": "Name", "Type": "Type", "Result": "Rcode", "Client": "Client", "Protocol": "Protocol"},
	"file": {"Action": "Action", "Path": "Path", "Size": "Size", "SHA-256": "SHA256", "Modified": "ModTime", "Note": "Note"},
	"http": {"URL": "Url", "Method": "Method", "Body": "Body"},
}

// cardObj rebuilds the guest object a card was made from; kind "http" is
// the "httpdump" event.
func cardObj(t *testing.T, c Card) (string, obj) {
	m := map[string]any{}
	headers := map[string]string{}
	for _, kv := range c.Detail {
		if kv.Value == "N/A" {
			continue
		}
		if kv.Group == "Headers" {
			headers[kv.Key] = kv.Value
			continue
		}
		if k, ok := detailKeys[c.Kind][kv.Key]; ok {
			m[k] = kv.Value
		}
	}
	kind := c.Kind
	if kind == "http" {
		kind = "httpdump"
		m["Headers"] = headers
	}
	b, _ := json.Marshal(m)
	return kind, objOf(t, string(b))
}

func TestRescoreLabViews(t *testing.T) {
	dir := os.Getenv("CHERRY_LAB_VIEWS")
	if dir == "" {
		t.Skip("set CHERRY_LAB_VIEWS to a directory of <run>/view.json")
	}
	paths, _ := filepath.Glob(filepath.Join(dir, "*", "view.json"))
	sort.Strings(paths)
	fmt.Println("| run | family | ANY.RUN | recorded | rescored | techniques |\n|---|---|---|---|---|---|")
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var v View
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		run := filepath.Base(filepath.Dir(p))
		family, anyrun := "?", "-"
		if b, err := os.ReadFile(filepath.Join(dir, "opt", "samples", run+".json")); err == nil {
			var rec struct {
				Family string `json:"family"`
				MB     struct {
					VI map[string]json.RawMessage `json:"vendor_intel"` // vendors differ in shape
				} `json:"mb"`
			}
			if json.Unmarshal(b, &rec) == nil {
				family = rec.Family
				var a []struct {
					Verdict string `json:"verdict"`
				}
				if json.Unmarshal(rec.MB.VI["ANY.RUN"], &a) == nil && len(a) > 0 {
					anyrun = a[0].Verdict
				}
			}
		}
		lanes := [][]Card{v.Proc, v.Reg, v.Net, v.HTTP, v.DNS, v.File}
		var techs []string
		for _, lane := range lanes {
			for i := range lane {
				kind, o := cardObj(t, lane[i])
				lane[i].Tags = tagsFor(kind, o)
				for _, tg := range lane[i].Tags {
					t.Logf("%s: %s %s", run[:min(8, len(run))], tg.ID, tg.Why)
				}
			}
		}
		nv := verdictOf(lanes...)
		for _, r := range nv.Reasons {
			techs = append(techs, strings.SplitN(r, " ", 2)[0])
		}
		fmt.Printf("| %s | %s | %s | %s %d | %s %d | %s |\n", run[:min(8, len(run))], family, anyrun,
			v.Verdict.Level, v.Verdict.Score, nv.Level, nv.Score, strings.Join(techs, ", "))
		if run == "smoke" && nv.Level != "malicious" {
			t.Errorf("smoke run is no longer malicious: %+v", nv)
		}
	}
}
