package session

import (
	"fmt"
	"sync"
	"testing"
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
