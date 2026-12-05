package web

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// #22: name and tags round-trip through the session list; bad labels and
// unknown sessions get the right status.
func TestSessionsCanBeNamedAndTagged(t *testing.T) {
	e := newEnv(t, fakeAI{})
	rec := e.do(upload(t, "win11", "s.zip", []byte("z")))
	var run struct{ Session string }
	json.Unmarshal(rec.Body.Bytes(), &run)
	do := func(method, path, body string) int {
		return e.do(httptest.NewRequest(method, path, strings.NewReader(body))).Code
	}
	if c := do("PATCH", "/api/sessions/"+run.Session, `{"name":"Loader","tags":["Emotet","c2"]}`); c != 200 {
		t.Fatalf("patch: %d", c)
	}
	var list []struct {
		ID, Name string
		Tags     []string
	}
	json.Unmarshal(e.do(httptest.NewRequest("GET", "/api/sessions", nil)).Body.Bytes(), &list)
	if len(list) != 1 || list[0].Name != "Loader" || strings.Join(list[0].Tags, ",") != "emotet,c2" {
		t.Fatalf("list: %+v", list)
	}
	for body, want := range map[string]int{`{"tags":["<b>"]}`: 400, `{"name":"a\u0007"}`: 400, `not json`: 400} {
		if c := do("PATCH", "/api/sessions/"+run.Session, body); c != want {
			t.Errorf("patch %s: %d, want %d", body, c, want)
		}
	}
	if c := do("PATCH", "/api/sessions/4d6f7a1c-0000-4000-8000-000000000000", `{"name":"x"}`); c != 404 {
		t.Fatalf("unknown session: %d", c)
	}
}

// Deleting refuses the running session, then removes the log and the
// screenshots; a cross-site page cannot delete anything.
func TestDeleteRemovesScreenshotsAndRefusesTheRunningSession(t *testing.T) {
	e := newEnv(t, fakeAI{})
	rec := e.do(upload(t, "win11", "s.zip", []byte("z")))
	var run struct{ Session string }
	json.Unmarshal(rec.Body.Bytes(), &run)
	path := "/api/sessions/" + run.Session
	eventually(t, "a screenshot", func() bool {
		m, _ := filepath.Glob(filepath.Join(e.cfg.ScreenshotsDir(run.Session), "*.png"))
		return len(m) > 0
	})
	if c := e.do(httptest.NewRequest("DELETE", path, nil)).Code; c != 409 {
		t.Fatalf("delete running: %d", c)
	}
	e.post("/api/stop", `{"os":"win11"}`)
	cross := httptest.NewRequest("DELETE", path, nil)
	cross.Header.Set("Sec-Fetch-Site", "cross-site")
	cross.Header.Set("Origin", "https://evil.example")
	if c := e.do(cross).Code; c != 403 {
		t.Fatalf("cross-site delete: %d", c)
	}
	if c := e.do(httptest.NewRequest("DELETE", path, nil)).Code; c != 200 {
		t.Fatalf("delete: %d", c)
	}
	if _, err := os.Stat(e.cfg.ScreenshotsDir(run.Session)); !os.IsNotExist(err) {
		t.Fatalf("screenshots left behind: %v", err)
	}
	if c := e.do(httptest.NewRequest("DELETE", path, nil)).Code; c != 404 {
		t.Fatalf("second delete: %d", c)
	}
}

// #18: a dropped file downloads as an inert attachment under a host-chosen
// name; anything but a 64-hex hash is refused; deleting the session deletes
// the drops.
func TestDroppedFileDownloadsAsInertAttachment(t *testing.T) {
	e := newEnv(t, fakeAI{})
	rec := e.do(upload(t, "win11", "s.zip", []byte("z")))
	var run struct{ Session string }
	json.Unmarshal(rec.Body.Bytes(), &run)
	sum := strings.Repeat("0f", 32)
	os.MkdirAll(e.cfg.DropsDir(run.Session), 0o755)
	os.WriteFile(filepath.Join(e.cfg.DropsDir(run.Session), sum), []byte("<html><script>alert(1)</script>"), 0o644)
	base := "/api/sessions/" + run.Session + "/drops/"
	res := e.do(httptest.NewRequest("GET", base+sum, nil))
	h := res.Header()
	if res.Code != 200 || res.Body.String() != "<html><script>alert(1)</script>" ||
		h.Get("Content-Type") != "application/octet-stream" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Content-Disposition") != `attachment; filename="`+sum+`.bin"` || !strings.HasPrefix(h.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("download: %d %v", res.Code, h)
	}
	for _, bad := range []string{strings.Repeat("0F", 32), "..%2f..%2fcurrent.zip", sum[:63]} {
		if c := e.do(httptest.NewRequest("GET", base+bad, nil)).Code; c != 400 {
			t.Errorf("%s: %d", bad, c)
		}
	}
	if c := e.do(httptest.NewRequest("GET", base+strings.Repeat("1f", 32), nil)).Code; c != 404 {
		t.Fatalf("unknown hash: %d", c)
	}
	e.post("/api/stop", `{"os":"win11"}`)
	if c := e.do(httptest.NewRequest("DELETE", "/api/sessions/"+run.Session, nil)).Code; c != 200 {
		t.Fatalf("delete: %d", c)
	}
	if _, err := os.Stat(e.cfg.DropsDir(run.Session)); !os.IsNotExist(err) {
		t.Fatalf("drops left after delete: %v", err)
	}
}

// #29: the run's capture starts with the run and is stopped by Stop (the
// recorder's context ends), downloads as an attachment, and is deleted with
// the session.
func TestPacketCaptureFollowsTheRunAndDownloads(t *testing.T) {
	e := newEnv(t, fakeAI{})
	stopped, quit := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(quit) }) // runs before the server's Close, so a broken stop fails instead of hanging
	e.srv.d.PCAP = func(ctx context.Context, osName, path string) error {
		if osName != "win11" {
			t.Errorf("capture for %q", osName)
		}
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, []byte("pcapng-bytes"), 0o644)
		select {
		case <-ctx.Done():
			close(stopped)
		case <-quit:
		}
		return nil
	}
	analysed := make(chan [2]string, 1) // #30: the finished capture goes to post-run analysis
	e.srv.d.AfterPCAP = func(_ context.Context, id, path string) { analysed <- [2]string{id, path} }
	rec := e.do(upload(t, "win11", "s.zip", []byte("z")))
	var run struct{ Session string }
	json.Unmarshal(rec.Body.Bytes(), &run)
	path := "/api/sessions/" + run.Session + "/pcap"
	eventually(t, "the capture file", func() bool { return e.do(httptest.NewRequest("GET", path, nil)).Code == 200 })
	e.post("/api/stop", `{"os":"win11"}`)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not stop the packet capture")
	}
	select {
	case a := <-analysed:
		if a[0] != run.Session || a[1] != filepath.Join(e.cfg.PCAPDir(run.Session), "run.pcapng") {
			t.Fatalf("analysed %v", a)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the finished capture was not analysed")
	}
	got := e.do(httptest.NewRequest("GET", path, nil))
	if got.Body.String() != "pcapng-bytes" || !strings.HasPrefix(got.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("download: %d %q %q", got.Code, got.Body, got.Header().Get("Content-Disposition"))
	}
	if c := e.do(httptest.NewRequest("GET", "/api/sessions/..%2f..%2fetc/pcap", nil)).Code; c != 400 && c != 404 {
		t.Errorf("traversal id: %d", c)
	}
	if c := e.do(httptest.NewRequest("DELETE", "/api/sessions/"+run.Session, nil)).Code; c != 200 {
		t.Fatalf("delete: %d", c)
	}
	if _, err := os.Stat(e.cfg.PCAPDir(run.Session)); !os.IsNotExist(err) {
		t.Fatalf("capture left behind after delete: %v", err)
	}
}

// #30: an IDS pass still running when Cherry shuts down is cancelled, so
// Close does not wait out its timeout.
func TestCloseCancelsPostRunAnalysis(t *testing.T) {
	e := newEnv(t, fakeAI{})
	e.srv.d.PCAP = func(ctx context.Context, _, _ string) error { <-ctx.Done(); return nil }
	started := make(chan struct{})
	e.srv.d.AfterPCAP = func(ctx context.Context, _, _ string) { close(started); <-ctx.Done() }
	e.do(upload(t, "win11", "s.zip", []byte("z")))
	e.post("/api/stop", `{"os":"win11"}`)
	<-started
	done := make(chan struct{})
	go func() { e.srv.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited for the analysis")
	}
}
