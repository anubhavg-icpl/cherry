// Package session owns the analysis-session lifecycle and its on-disk event log.
//
// Format (db/sessions/<uuid>.jsonl): one JSON object per line,
//
//	{"ts": <unix milliseconds>, "type": "<proc|proctree|reg|net|httpdump>", "data": <raw JSON>}
//
// Why JSONL with millisecond stamps: the Python version kept one JSON object
// keyed by unix *seconds*, rewrote the whole file on every POST, and silently
// dropped events that landed in the same second. Append-only lines under a
// mutex fix both the data loss and the O(n) rewrite. Files are ordered by ts
// because Append is serialised and time is read under the lock.
//
// Labels live beside the log in <uuid>.meta.json (meta.go).
//
// Invariant: Store is the ONLY writer of session files. Every guest POST
// goes through AppendFrom (only the guest bound to the session, guest.go)
// and every MITM/DNS capture through Append; both write only to the active
// session. AppendTo is for the HOST's own post-run analysis (#30: IDS alerts
// over the finished PCAP) and is never reachable from guest input.
package session

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Event is one captured observation.
type Event struct {
	TS   int64           `json:"ts"` // unix milliseconds, assigned by the host on receipt
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

// Info describes a stored session for the replay picker.
type Info struct {
	ID      string    `json:"id"`
	ModTime time.Time `json:"mod_time"`
	Meta              // analyst labels (meta.go)
}

// ErrNoSession is returned by Append when no session has ever been started.
var ErrNoSession = errors.New("session: no session started")

// Store is safe for concurrent use.
type Store struct {
	dir string
	now func() time.Time // injectable for tests

	mu       sync.Mutex
	current  string
	active   bool
	lastSeen time.Time
	// One guest per session (guest.go): expect is the address the run was
	// started for (zero = first claimer), guest the one bound to it.
	expect, guest netip.Addr
	// The bound guest's screen-server password (screen.go); memory only.
	screen Secret
}

func NewStore(dir string) *Store { return &Store{dir: dir, now: time.Now} }

// Start begins a new session and returns its id.
func (s *Store) Start() (string, error) {
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current = uuid.NewString()
	s.active = true
	s.expect, s.guest, s.screen = netip.Addr{}, netip.Addr{}, "" // a new session has no guest yet
	return s.current, nil
}

// Stop marks the current session inactive; the guest sees "no" from then on.
func (s *Store) Stop() {
	s.mu.Lock()
	s.active = false
	s.expect, s.guest, s.screen = netip.Addr{}, netip.Addr{}, "" // the binding ends with the session
	s.mu.Unlock()
}

// Current returns the latest session id and whether it is active.
func (s *Store) Current() (id string, active bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current, s.active
}

// Touch records a guest keepalive.
func (s *Store) Touch() {
	s.mu.Lock()
	s.lastSeen = s.now()
	s.mu.Unlock()
}

// LastSeen is the time of the last guest keepalive (zero if never).
func (s *Store) LastSeen() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSeen
}

// Append writes one event to the current session. typ must be a bare word;
// data must be valid JSON.
// Host-side recorders use it; guest input goes through AppendFrom (guest.go).
func (s *Store) Append(typ string, data []byte) (Event, error) {
	if err := checkEvent(typ, data); err != nil {
		return Event{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendLocked(typ, data)
}

func checkEvent(typ string, data []byte) error {
	if typ == "" || strings.ContainsAny(typ, "/\\?#. ") {
		return fmt.Errorf("session: bad event type %q", typ)
	}
	if !json.Valid(data) {
		return errors.New("session: event data is not valid JSON")
	}
	return nil
}

// appendLocked writes to the current session; caller holds s.mu.
func (s *Store) appendLocked(typ string, data []byte) (Event, error) {
	if s.current == "" {
		return Event{}, ErrNoSession
	}
	ev := Event{TS: s.now().UnixMilli(), Type: typ, Data: json.RawMessage(bytes.TrimSpace(data))}
	line, err := json.Marshal(ev)
	if err != nil {
		return Event{}, err
	}
	f, err := os.OpenFile(s.path(s.current), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return Event{}, err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return ev, err
}

// AppendTo writes a host-produced event to session id, running or finished
// (#30). It is stamped now, like Append, so files stay in time order; an
// event about an earlier moment carries that time in its data.
func (s *Store) AppendTo(id, typ string, data []byte) error {
	if !validID(id) {
		return fmt.Errorf("session: bad id %q", id)
	}
	if typ == "" || strings.ContainsAny(typ, "/\\?#. ") {
		return fmt.Errorf("session: bad event type %q", typ)
	}
	if !json.Valid(data) {
		return errors.New("session: event data is not valid JSON")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path(id), os.O_WRONLY|os.O_APPEND, 0o644) // no O_CREATE: only an existing session
	if err != nil {
		return err
	}
	defer f.Close()
	line, err := json.Marshal(Event{TS: s.now().UnixMilli(), Type: typ, Data: json.RawMessage(bytes.TrimSpace(data))})
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

// Load reads every event of a session in file (= time) order. A missing file
// is an empty session, not an error: the guest may not have posted yet.
func (s *Store) Load(id string) ([]Event, error) {
	if !validID(id) {
		return nil, fmt.Errorf("session: bad id %q", id)
	}
	s.mu.Lock() // a concurrent Append must not be read half-written
	defer s.mu.Unlock()
	f, err := os.Open(s.path(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 256<<20) // proctree dumps can be many MB on one line
	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return out, fmt.Errorf("session %s: %w", id, err)
		}
		out = append(out, ev)
	}
	return out, sc.Err()
}

// List returns stored sessions, newest first.
func (s *Store) List() ([]Info, error) {
	ents, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Info
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".jsonl")
		if !ok || e.IsDir() || !validID(id) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Info{ID: id, ModTime: fi.ModTime(), Meta: s.readMeta(id)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModTime.After(out[j].ModTime) })
	return out, nil
}

func (s *Store) path(id string) string { return filepath.Join(s.dir, id+".jsonl") }

// validID guards every id that reaches the filesystem (ids come from URLs).
func validID(id string) bool { return uuid.Validate(id) == nil }
