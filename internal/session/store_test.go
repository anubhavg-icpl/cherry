package session

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Python's ThreadingTCPServer did read-modify-write on one JSON file with no
// lock, so concurrent guest POSTs lost events.
func TestConcurrentAppendsLoseNothing(t *testing.T) {
	s := NewStore(t.TempDir())
	id, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Append("proc", []byte(fmt.Sprintf(`{"i":%d}`, i))); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	evs, err := s.Load(id)
	if err != nil || len(evs) != 200 {
		t.Fatalf("got %d events, err %v", len(evs), err)
	}
	for i := 1; i < len(evs); i++ {
		if evs[i].TS < evs[i-1].TS {
			t.Fatal("events not in time order")
		}
	}
}

// The type comes from the URL; it must never steer a filesystem path.
func TestAppendRejectsPathLikeType(t *testing.T) {
	s := NewStore(t.TempDir())
	s.Start()
	for _, typ := range []string{"", "../x", "a/b", "net?x=1"} {
		if _, err := s.Append(typ, []byte(`{}`)); err == nil {
			t.Errorf("type %q accepted", typ)
		}
	}
}

func TestLoadRejectsNonUUIDID(t *testing.T) {
	s := NewStore(t.TempDir())
	if _, err := s.Load("../../etc/passwd"); err == nil {
		t.Fatal("path traversal id accepted")
	}
}

func TestLoadOfSessionWithNoEventsYetIsEmptyNotError(t *testing.T) {
	s := NewStore(t.TempDir())
	id, _ := s.Start()
	if evs, err := s.Load(id); err != nil || len(evs) != 0 {
		t.Fatalf("got %v, %v", evs, err)
	}
}

// The replay picker lists this directory, which also holds the screenshots
// folder and anything else a user drops there; only real sessions may be
// offered (a non-UUID name would then be refused by Load), newest first.
func TestListOffersOnlySessionsNewestFirst(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	old, _ := s.Start()
	s.Append("proc", []byte(`{}`))
	newer, _ := s.Start()
	s.Append("proc", []byte(`{}`))
	os.Chtimes(filepath.Join(dir, old+".jsonl"), time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	os.MkdirAll(filepath.Join(dir, "screenshots", old), 0o755)
	os.WriteFile(filepath.Join(dir, "notes.jsonl"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, newer+".json"), []byte("x"), 0o644)
	got, err := s.List()
	if err != nil || len(got) != 2 || got[0].ID != newer || got[1].ID != old {
		t.Fatalf("List = %+v, %v; want [%s %s]", got, err, newer, old)
	}
	if l, err := NewStore(filepath.Join(dir, "missing")).List(); err != nil || l != nil {
		t.Fatalf("missing dir: %v %v", l, err)
	}
}

// Stop must end the session for the guest but keep its id (the UI still
// shows and replays it), and a new Start must not touch the old record.
func TestStopKeepsTheRecordAndStartBeginsAFreshOne(t *testing.T) {
	s := NewStore(t.TempDir())
	if _, err := s.Append("proc", []byte(`{}`)); err != ErrNoSession {
		t.Fatalf("append before start: %v", err)
	}
	a, _ := s.Start()
	s.Append("proc", []byte(`{"n":1}`))
	s.Stop()
	if id, active := s.Current(); id != a || active {
		t.Fatalf("after stop: %q %v", id, active)
	}
	b, _ := s.Start()
	s.Append("proc", []byte(`{"n":2}`))
	if b == a {
		t.Fatal("Start reused the session id")
	}
	ea, _ := s.Load(a)
	eb, _ := s.Load(b)
	if len(ea) != 1 || len(eb) != 1 || string(ea[0].Data) != `{"n":1}` {
		t.Fatalf("records mixed: a=%v b=%v", ea, eb)
	}
}

// A torn last line (host killed mid-write) must not hide the events before it.
func TestCorruptLineKeepsTheEventsBeforeIt(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	id, _ := s.Start()
	s.Append("proc", []byte(`{"n":1}`))
	f, _ := os.OpenFile(filepath.Join(dir, id+".jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"ts":1,"type":"pr`)
	f.Close()
	evs, err := s.Load(id)
	if err == nil || len(evs) != 1 {
		t.Fatalf("got %d events, err %v; want the 1 good event and an error", len(evs), err)
	}
}

// The guest's last check-in drives the UI's "agent seen" status.
func TestTouchRecordsTheGuestKeepalive(t *testing.T) {
	s := NewStore(t.TempDir())
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s.now = func() time.Time { return at }
	if !s.LastSeen().IsZero() {
		t.Fatal("seen before any keepalive")
	}
	s.Touch()
	if !s.LastSeen().Equal(at) {
		t.Fatalf("LastSeen = %v", s.LastSeen())
	}
}

// #30: the host appends its post-run analysis to a finished session, in
// time order, never creating a session that does not exist.
func TestAppendToWritesAFinishedSessionOnly(t *testing.T) {
	s := NewStore(t.TempDir())
	id, _ := s.Start()
	s.Append("proc", []byte(`{"a":1}`))
	s.Stop()
	if err := s.AppendTo(id, "ids", []byte(`{"sid":1}`)); err != nil {
		t.Fatal(err)
	}
	evs, _ := s.Load(id)
	if len(evs) != 2 || evs[1].Type != "ids" || evs[1].TS < evs[0].TS {
		t.Fatalf("events: %+v", evs)
	}
	if err := s.AppendTo("4d6f7a1c-0000-4000-8000-000000000000", "ids", []byte(`{}`)); err == nil {
		t.Fatal("AppendTo created a session")
	}
	if err := s.AppendTo("../x", "ids", []byte(`{}`)); err == nil {
		t.Fatal("AppendTo accepted a path as id")
	}
}
