package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/anubhavg-icpl/cherry/internal/session"
)

// One guest per session, named up front: on a shared remote guest network
// the analyst names the instance the run is for, and no other guest can
// claim it even if it polls first. Anything that is not a guest address on
// a guest network is refused before the VM is touched.
func TestRunNamingItsGuestIsBoundToThatGuestOnly(t *testing.T) {
	e := newEnv(t, fakeAI{})
	e.srv.d.GuestNets = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("10.77.2.1/24")} }
	run := func(guest string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		mw.WriteField("os", "win10")
		mw.WriteField("guest", guest)
		fw, _ := mw.CreateFormFile("sample", "s.zip")
		fw.Write([]byte("z"))
		mw.Close()
		r := httptest.NewRequest("POST", "/api/run", &buf)
		r.Header.Set("Content-Type", mw.FormDataContentType())
		return e.do(r)
	}
	for _, bad := range []string{"10.77.2.300", "10.77.2.1", "192.168.1.5", "evil.example"} {
		if rec := run(bad); rec.Code != http.StatusBadRequest || e.vm.runs.Load() != 0 {
			t.Fatalf("guest %q: %d %s, %d VM runs", bad, rec.Code, rec.Body, e.vm.runs.Load())
		}
	}
	rec := run("10.77.2.10")
	if rec.Code != 200 {
		t.Fatalf("named guest run: %d %s", rec.Code, rec.Body)
	}
	var r struct{ Session string }
	json.Unmarshal(rec.Body.Bytes(), &r)
	if _, _, err := e.st.Claim(netip.MustParseAddr("10.77.2.99")); !errors.Is(err, session.ErrNotSessionGuest) {
		t.Fatalf("another guest claimed the named guest's run: %v", err)
	}
	if id, _, err := e.st.Claim(netip.MustParseAddr("10.77.2.10")); err != nil || id != r.Session {
		t.Fatalf("named guest: %q %v, want %q", id, err, r.Session)
	}
	e.post("/api/stop", `{"os":"win10"}`)
	if rec := run(""); rec.Code != 200 || e.st.ExpectedGuest().IsValid() {
		t.Fatalf("a run without a guest must stay first-claimer: %d, expected %v", rec.Code, e.st.ExpectedGuest())
	}
}
