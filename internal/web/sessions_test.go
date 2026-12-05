package web

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
