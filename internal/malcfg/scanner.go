// scanner.go: the host's drop hook that runs the extractors on each newly
// stored file and records what they find.
//
// Invariants:
//   - It is one more scanner in cmd/cherry's scanDrops chain, so it sees the
//     same files the YARA scan does: the guest's drops (process memory dumps
//     among them) and the submitted sample's own files. It cannot tell which
//     is which, and does not need to: a PE file is always tried, anything
//     else (a dump) only when YARA named a family it has an extractor for.
//   - YARA's answer reaches it through Named, which the YARA hook calls
//     before this hook runs (scanDrops runs them in order; cmd/cherry has a
//     test for that order). Without YARA (no yr on PATH) dumps are not read.
//   - One "malconfig" event per configuration, written with Record
//     (session.Store.AppendTo): host-written, so guestapi.hostOnly refuses it
//     from a guest. Failures are logged, never fatal: a scan that finds
//     nothing is the normal case.
package malcfg

import (
	"encoding/json"
	"io"
	"os"
	"sync"
)

const maxNamed = 256 // Named entries kept at once; each lives until its Scan

// Scanner records configurations as events.
type Scanner struct {
	// Record appends a host-written event to session id (Store.AppendTo).
	Record func(id, typ string, data []byte) error
	Logf   func(format string, args ...any)

	mu    sync.Mutex
	names map[string][]string // session + "/" + sha256 -> what YARA called the content
}

// Named tells the scanner what YARA called the content sum of session id
// (family and rule names), for the Scan of that same content that follows.
func (s *Scanner) Named(id, sum string, names []string) {
	if len(names) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.names == nil || len(s.names) >= maxNamed {
		s.names = map[string][]string{}
	}
	s.names[id+"/"+sum] = names
}

func (s *Scanner) take(id, sum string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := id + "/" + sum
	n := s.names[k]
	delete(s.names, k)
	return n
}

func (s *Scanner) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Scan reads the stored file at path (content sum) and records each
// configuration found in it into session id.
func (s *Scanner) Scan(id, path, sum string) {
	names := s.take(id, sum)
	data, err := readContent(path, len(names) > 0)
	if err != nil {
		s.logf("malcfg: %s: %v", sum, err)
		return
	}
	cfgs, errs := Run(data, names)
	for _, err := range errs {
		s.logf("malcfg: %s: %v", sum, err)
	}
	for _, c := range cfgs {
		c.SHA256 = sum
		b, err := json.Marshal(c)
		if err == nil && s.Record != nil {
			err = s.Record(id, EventType, b)
		}
		if err != nil {
			s.logf("malcfg: record %s configuration of %s: %v", c.Family, sum, err)
			continue
		}
		s.logf("malcfg: %s: %s configuration, %d C2 entries", sum, c.Family, len(c.C2))
	}
}

// readContent returns the file's bytes, or nil when there is nothing to
// extract: empty, over MaxInput, or (unless wanted: YARA named a family)
// not a PE, which is decided from its first bytes so that a 32 MiB dump
// nobody asked about is not read.
func readContent(path string, wanted bool) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := fi.Size()
	if size == 0 || size > MaxInput {
		return nil, nil
	}
	if !wanted {
		head := make([]byte, min(size, maxLfanew+0x40))
		if _, err := f.ReadAt(head, 0); err != nil && err != io.EOF {
			return nil, err
		}
		if !peHeaderAt(head, 0) {
			return nil, nil
		}
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, size), data); err != nil {
		return nil, err
	}
	return data, nil
}
