// files.go: file activity in the guest (#18), portable (Windows and Linux).
//
// A polling scanner: it needs no OS API beyond ReadDir/Stat, behaves the
// same on both guests and is tested on any OS. Its cost is resolution: a
// file created and deleted between two scans is not seen by it. On Linux,
// fanotify pushes writes in between (filewatch.go, pushed below). Each scan walks FileRoot directories to a depth limit and with a
// global entry cap, so a sample spraying a million files slows nothing down
// (the overflow is reported once, as a "truncated" event).
//
// The first scan of a session is the baseline and is not reported; after
// that every new path is "created", a changed size or mtime "modified", a
// vanished path "deleted". Created/modified files get a SHA-256 (files over
// fileHashMax are not hashed) and, when at most dropMax bytes, are uploaded
// once per content hash so the analyst can download what the sample dropped.
//
// WIRE CONTRACT with internal/guestapi and internal/analysis fileCard:
// POST /api/post/file with []FileEvent; POST /api/drop with the raw bytes
// and the guest path in the X-Cherry-Path header.
package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	fileScanMax = 20000    // entries visited per scan, all roots together
	fileHashMax = 64 << 20 // larger files are reported without a hash
	dropMax     = 32 << 20 // larger files are not uploaded (host enforces it too)
)

// FileRoot is one watched directory. Depth 0 = only its direct entries.
// Skip names directories (base names, case-insensitive) never entered,
// e.g. browser caches that churn on every page.
type FileRoot struct {
	Dir   string
	Depth int
	Skip  []string
}

// FileEvent is one change (field names are what the host shows).
type FileEvent struct {
	Action  string `json:"Action"` // "created" | "modified" | "deleted" | "truncated"
	Path    string `json:"Path"`
	Size    int64  `json:"Size"`
	SHA256  string `json:"SHA256,omitempty"`
	ModTime string `json:"ModTime,omitempty"` // RFC 3339
	Note    string `json:"Note,omitempty"`    // why there is no hash, or the scan cap
}

type fileInfo struct {
	size int64
	mod  time.Time
}

// fileScanner diffs successive scans of its roots; mu serialises the
// scanner goroutine and pushed events (#36).
type fileScanner struct {
	mu       sync.Mutex
	roots    []FileRoot
	max      int // entries per scan: fileScanMax (tests lower it)
	prev     map[string]fileInfo
	capped   bool            // the cap was already reported this session
	gone     map[string]bool // pushed paths already deleted (pushedGone)
	uploaded map[string]bool
}

func newFileScanner(roots []FileRoot) *fileScanner {
	return &fileScanner{roots: roots, max: fileScanMax, uploaded: map[string]bool{}}
}

// scan returns the current view, whether the entry cap was hit, and the
// roots walked in full before it was (in roots order: see FileRoots).
func (s *fileScanner) scan() (map[string]fileInfo, bool, []FileRoot) {
	cur := map[string]fileInfo{}
	visited := 0
	var complete []FileRoot
	for _, r := range s.roots {
		root := filepath.Clean(r.Dir)
		base := strings.Count(root, string(filepath.Separator))
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil { // unreadable or vanished: skip, never abort the scan
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if visited++; visited > s.max {
				return fs.SkipAll
			}
			if d.IsDir() {
				if p != root && (strings.Count(p, string(filepath.Separator))-base > r.Depth || skipped(d.Name(), r.Skip)) {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() { // links, pipes, devices: no content to report
				return nil
			}
			if fi, err := d.Info(); err == nil {
				cur[p] = fileInfo{fi.Size(), fi.ModTime()}
			}
			return nil
		})
		if visited <= s.max {
			complete = append(complete, r)
		}
	}
	return cur, visited > s.max, complete
}

func skipped(name string, skip []string) bool {
	for _, s := range skip {
		if strings.EqualFold(name, s) {
			return true
		}
	}
	return false
}

// next scans and returns the changes since the last call; the first call
// only records the baseline.
func (s *fileScanner) next() []FileEvent {
	cur, capped, complete := s.scan() // outside the lock: a walk takes a while
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.prev == nil {
		s.prev = cur
		return nil
	}
	var out []FileEvent
	for p, fi := range cur {
		old, seen := s.prev[p]
		switch {
		case !seen:
			out = append(out, describe("created", p, fi))
		case old.size != fi.size || !old.mod.Equal(fi.mod):
			out = append(out, describe("modified", p, fi))
		}
	}
	if !capped {
		for p, fi := range s.prev {
			if _, ok := cur[p]; !ok {
				out = append(out, FileEvent{Action: "deleted", Path: p, Size: fi.size})
			}
		}
		s.prev = cur
	} else {
		// A capped scan misses entries: they are not deletions, EXCEPT in
		// the roots walked in full before the cap (the sample's own folder
		// is first, FileRoots): a sample deleting itself must not hide
		// behind a large home directory.
		// underRoots: the same depth and skip rules the walk applied.
		for p, fi := range s.prev {
			if _, ok := cur[p]; !ok && underRoots(p, complete) {
				out = append(out, FileEvent{Action: "deleted", Path: p, Size: fi.size})
				delete(s.prev, p)
			}
		}
		for p, fi := range cur {
			s.prev[p] = fi
		}
	}
	if capped && !s.capped {
		s.capped = true
		out = append(out, FileEvent{Action: "truncated", Note: fmt.Sprintf("more than %d entries under the watched folders; later scans see only part of them", s.max)})
	}
	sortEvents(out)
	return out
}

func describe(action, p string, fi fileInfo) FileEvent {
	ev := FileEvent{Action: action, Path: p, Size: fi.size, ModTime: fi.mod.UTC().Format(time.RFC3339)}
	if fi.size > fileHashMax {
		ev.Note = "larger than 64 MiB: not hashed"
		return ev
	}
	h, err := hashFile(p)
	if err != nil {
		ev.Note = "could not read: " + err.Error() // e.g. locked by the writer on Windows
		return ev
	}
	ev.SHA256 = h
	return ev
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, fileHashMax+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// pushed turns one written file (fanotify) into an event, at once, while
// it still exists. False: before the baseline, outside the roots, not a
// regular file, gone, or unchanged since the scanner or a push saw it.
// Recording it in prev is what keeps the next scan from repeating it and
// makes a later deletion show as "deleted".
func (s *fileScanner) pushed(p string) (FileEvent, bool) {
	if !underRoots(p, s.roots) {
		return FileEvent{}, false
	}
	st, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return s.pushedGone(p)
	}
	if err != nil || !st.Mode().IsRegular() {
		return FileEvent{}, false
	}
	fi := fileInfo{st.Size(), st.ModTime()}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.prev == nil {
		return FileEvent{}, false
	}
	action := "created"
	if old, seen := s.prev[p]; seen {
		if old.size == fi.size && old.mod.Equal(fi.mod) {
			return FileEvent{}, false
		}
		action = "modified"
	}
	s.prev[p] = fi
	return describe(action, p, fi), true
}

// pushedGone: the file was written and is already deleted when its event
// is handled (Windows ETW arrives about a second late). Its path is still
// evidence: reported once as created, without content. A path the scanner
// knows is left to the scan, which reports it deleted.
func (s *fileScanner) pushedGone(p string) (FileEvent, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, seen := s.prev[p]; s.prev == nil || seen || s.gone[p] {
		return FileEvent{}, false
	}
	if s.gone == nil || len(s.gone) >= fileScanMax {
		s.gone = map[string]bool{} // bounded: a create/delete loop must not grow it
	}
	s.gone[p] = true
	return FileEvent{Action: "created", Path: p, Note: "deleted before it could be read"}, true
}

// sortEvents orders by path so posts are deterministic (map order is not).
func sortEvents(evs []FileEvent) {
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Path < evs[j].Path })
}

// toUpload picks the events whose bytes should go to the host: created or
// modified, hashed, small enough, and that content not sent yet.
func (s *fileScanner) toUpload(evs []FileEvent) []FileEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []FileEvent
	for _, e := range evs {
		if (e.Action == "created" || e.Action == "modified") && e.SHA256 != "" && e.Size <= dropMax && !s.uploaded[e.SHA256] {
			s.uploaded[e.SHA256] = true
			out = append(out, e)
		}
	}
	return out
}
