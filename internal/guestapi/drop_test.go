package guestapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/anubhavg-icpl/cherry/internal/session"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func postDrop(t *testing.T, base, guestPath string, body []byte) int {
	t.Helper()
	req, _ := http.NewRequest("POST", base+"/api/drop", bytes.NewReader(body))
	req.Header.Set("X-Cherry-Path", url.PathEscape(guestPath))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// #18: a dropped file is stored under the hash the HOST computed (never a
// guest-chosen name), recorded with its guest path, and stored once even
// when dropped twice.
func TestDropIsStoredByHostHashAndRecorded(t *testing.T) {
	ts, st, dir := newServer(t)
	if c := postDrop(t, ts.URL, `C:\x.exe`, []byte("MZ")); c != http.StatusConflict {
		t.Fatalf("drop outside a session: %d", c)
	}
	id := startClaimed(t, ts, st)
	evil := `..\..\..\Windows\System32\evil.dll`
	for _, p := range []string{evil, `C:\copy.dll`} {
		if c := postDrop(t, ts.URL, p, []byte("MZ dropped")); c != 200 {
			t.Fatalf("drop %s: %d", p, c)
		}
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "drops", id))
	if len(ents) != 1 || ents[0].Name() != sum([]byte("MZ dropped")) {
		t.Fatalf("stored: %v", ents)
	}
	evs, _ := st.Load(id)
	var got []DropEvent
	for _, e := range fromGuest(evs) {
		var d DropEvent
		json.Unmarshal(e.Data, &d)
		got = append(got, d)
	}
	if len(got) != 2 || got[0].Path != evil || got[0].SHA256 != sum([]byte("MZ dropped")) || got[0].Size != 10 || got[1].Path != `C:\copy.dll` {
		t.Fatalf("events: %+v", got)
	}
}

// The guest is hostile: one file over MaxDrop is refused and nothing of it
// kept; the per-session file quota stops a disk-filling loop.
func TestDropQuotasBoundWhatTheGuestCanStore(t *testing.T) {
	ts, st, dir := newServer(t)
	id := startClaimed(t, ts, st)
	if c := postDrop(t, ts.URL, "/big", bytes.Repeat([]byte("A"), MaxDrop+1)); c != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized: %d", c)
	}
	ddir := filepath.Join(dir, "drops", id)
	if ents, _ := os.ReadDir(ddir); len(ents) != 0 {
		t.Fatalf("oversized upload left %d files", len(ents))
	}
	for i := range MaxDropFiles - 1 { // pre-fill the quota without 500 HTTP round trips
		os.WriteFile(filepath.Join(ddir, strings.Repeat("0", 60)+hexN(i)), []byte("x"), 0o644)
	}
	if c := postDrop(t, ts.URL, "/last", []byte("last one")); c != 200 {
		t.Fatalf("last within quota: %d", c)
	}
	if c := postDrop(t, ts.URL, "/over", []byte("one too many")); c != http.StatusInsufficientStorage {
		t.Fatalf("over quota: %d", c)
	}
}

func hexN(i int) string { return hex.EncodeToString([]byte{byte(i >> 8), byte(i)}) }

// #31: each distinct content is scanned once, from its stored file, after
// its "drop" event is recorded; the same bytes at another path are not
// scanned again (their matches are keyed by hash).
func TestEachNewDropIsScannedOnce(t *testing.T) {
	dir := t.TempDir()
	st := session.NewStore(filepath.Join(dir, "sessions"))
	var scanned []string
	s := &Server{Store: st, DropsDir: func(id string) string { return filepath.Join(dir, "drops", id) },
		ScanDrop: func(_, path, sha string) {
			b, _ := os.ReadFile(path)
			evs, _ := st.Load(mustCurrent(st))
			if sum(b) != sha || len(evs) == 0 || evs[len(evs)-1].Type != "drop" {
				t.Errorf("scan of %s: content %q, last event %+v", sha, b, evs)
			}
			scanned = append(scanned, sha)
		}}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	startClaimed(t, ts, st)
	for _, p := range []string{"/tmp/a", "/tmp/copy-of-a"} {
		postDrop(t, ts.URL, p, []byte("ELF payload"))
	}
	postDrop(t, ts.URL, "/tmp/b", []byte("other"))
	if len(scanned) != 2 || scanned[0] != sum([]byte("ELF payload")) || scanned[1] != sum([]byte("other")) {
		t.Fatalf("scanned %v", scanned)
	}
}

func mustCurrent(st *session.Store) string { id, _ := st.Current(); return id }
