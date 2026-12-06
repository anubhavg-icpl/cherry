package web

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/analysis"
	"github.com/anubhavg-icpl/cherry/internal/staticinfo"
)

// ANY.RUN shows "Static information" for a submitted PE; Cherry showed
// none. A submitted PE gets a host-written "static" event for its content
// (analysis joins it onto the card by SHA-256), recorded before the scan
// hook runs.
func TestSubmittedPEGetsAStaticEvent(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not on PATH")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixture\n\ngo 1.22\n"), 0o644)
	cmd := exec.Command(gobin, "build", "-o", "fixture.exe", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	exe, _ := os.ReadFile(filepath.Join(dir, "fixture.exe"))

	e := newEnv(t, fakeAI{})
	scanned := make(chan struct{}, 1)
	e.srv.d.ScanFile = func(id, path, sum string) { scanned <- struct{}{} }
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	w, _ := zw.Create("fixture.exe")
	w.Write(exe)
	zw.Close()
	rec := e.do(upload(t, "win10", "s.zip", z.Bytes()))
	if rec.Code != 200 {
		t.Fatalf("run: %d %s", rec.Code, rec.Body)
	}
	defer e.post("/api/stop", `{"os":"win10"}`)
	var r struct{ Session string }
	json.Unmarshal(rec.Body.Bytes(), &r)
	select {
	case <-scanned:
	case <-time.After(10 * time.Second):
		t.Fatal("never scanned")
	}
	evs, _ := e.st.Load(r.Session)
	var types []string
	var sf SampleFileEvent
	var st staticinfo.Info
	for _, ev := range evs {
		switch ev.Type {
		case "samplefile":
			json.Unmarshal(ev.Data, &sf)
		case "static":
			json.Unmarshal(ev.Data, &st)
		default:
			continue
		}
		types = append(types, ev.Type)
	}
	if strings.Join(types, ",") != "samplefile,static" || st.SHA256 != sf.SHA256 || st.Format != "PE32+" || st.PE == nil {
		t.Fatalf("events %v, samplefile %+v, static %s %+v", types, sf, st.Format, st.PE)
	}
}

// A lane the UI has no section for is data the analyst never sees: the
// configuration lane (#39) would be in every JSON response and on no screen.
// Every card lane of analysis.View needs its row, its counter and its
// empty-state entry in index.html.
func TestEveryCardLaneOfTheViewHasASectionInTheUI(t *testing.T) {
	page, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	lanes := 0
	typ := reflect.TypeOf(analysis.View{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type != reflect.TypeOf([]analysis.Card{}) {
			continue
		}
		lanes++
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		for _, want := range []string{`id="row-` + name + `"`, `id="n-` + name + `"`, `["` + name + `", "`} {
			if !strings.Contains(string(page), want) {
				t.Errorf("lane %q (View.%s): index.html lacks %s", name, f.Name, want)
			}
		}
	}
	if lanes != 8 { // proc reg net http dns file ids config: a new lane should come with this number
		t.Errorf("View has %d card lanes, this test knows 8", lanes)
	}
}
