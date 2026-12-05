package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func actions(evs []FileEvent) string {
	var s []string
	for _, e := range evs {
		s = append(s, e.Action+" "+filepath.Base(e.Path))
	}
	return strings.Join(s, ", ")
}

func hexsum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// #18: what existed at session start is not reported; afterwards creations,
// changes and deletions are, with the SHA-256 of the new content.
func TestFileChangesAfterTheBaselineAreReportedWithHashes(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "old.txt"), "old")
	write(t, filepath.Join(root, "gone.txt"), "bye")
	write(t, filepath.Join(root, "same.txt"), "aaa")
	s := newFileScanner([]FileRoot{{Dir: root, Depth: 3}})
	if evs := s.next(); evs != nil {
		t.Fatalf("baseline reported: %v", actions(evs))
	}
	write(t, filepath.Join(root, "a", "drop.exe"), "MZ payload")
	write(t, filepath.Join(root, "old.txt"), "changed!")
	os.Remove(filepath.Join(root, "gone.txt"))
	write(t, filepath.Join(root, "same.txt"), "bbb") // same size: only the mtime tells
	later := time.Now().Add(time.Hour)
	os.Chtimes(filepath.Join(root, "same.txt"), later, later)
	evs := s.next()
	if got := actions(evs); got != "created drop.exe, deleted gone.txt, modified old.txt, modified same.txt" {
		t.Fatalf("events: %s", got)
	}
	if evs[0].SHA256 != hexsum("MZ payload") || evs[0].Size != 10 || evs[2].SHA256 != hexsum("changed!") || evs[0].ModTime == "" {
		t.Fatalf("details: %+v", evs)
	}
	if evs := s.next(); evs != nil {
		t.Fatalf("no change, but reported: %v", actions(evs))
	}
}

// Depth and skip lists bound the walk: a browser cache or a deep tree does
// not flood the feed.
func TestDepthAndSkippedFoldersAreNotWatched(t *testing.T) {
	root := t.TempDir()
	s := newFileScanner([]FileRoot{{Dir: root, Depth: 1, Skip: []string{"cache"}}})
	s.next()
	write(t, filepath.Join(root, "d1", "ok.txt"), "1")
	write(t, filepath.Join(root, "d1", "d2", "deep.txt"), "2")
	write(t, filepath.Join(root, "Cache", "x.bin"), "3")
	if got := actions(s.next()); got != "created ok.txt" {
		t.Fatalf("events: %s", got)
	}
}

// A sample spraying files must not make a scan unbounded; past the cap the
// scan says so once, and unseen files are not reported as deleted.
func TestSprayedFilesHitTheCapOnceAndAreNotCalledDeleted(t *testing.T) {
	root := t.TempDir()
	s := newFileScanner([]FileRoot{{Dir: root, Depth: 1}})
	s.next()
	for i := range fileScanMax + 50 {
		os.WriteFile(filepath.Join(root, fmt.Sprintf("f%05d", i)), nil, 0o644)
	}
	evs := s.next()
	if len(evs) >= fileScanMax+50 || !hasAction(evs, "truncated") {
		t.Fatalf("cap not applied: %d events", len(evs))
	}
	// New names sorting first push others past the cap: unseen, not deleted.
	for i := range 100 {
		os.WriteFile(filepath.Join(root, fmt.Sprintf("a%03d", i)), nil, 0o644)
	}
	evs = s.next()
	if hasAction(evs, "deleted") || hasAction(evs, "truncated") {
		t.Fatalf("second capped scan: %d events, deleted=%v", len(evs), hasAction(evs, "deleted"))
	}
}

func hasAction(evs []FileEvent, a string) bool {
	for _, e := range evs {
		if e.Action == a {
			return true
		}
	}
	return false
}

// Uploads: new content only once per hash, never deletions, never files
// over dropMax or without a hash.
func TestEachDroppedContentIsUploadedOnce(t *testing.T) {
	s := newFileScanner(nil)
	evs := []FileEvent{
		{Action: "created", Path: "/a", Size: 3, SHA256: "h1"},
		{Action: "created", Path: "/copy-of-a", Size: 3, SHA256: "h1"},
		{Action: "deleted", Path: "/d", Size: 3},
		{Action: "modified", Path: "/locked", Size: 3, Note: "could not read"},
		{Action: "created", Path: "/big", Size: dropMax + 1, SHA256: "b"},
	}
	if got := s.toUpload(evs); len(got) != 1 || got[0].Path != "/a" {
		t.Fatalf("first: %+v", got)
	}
	again := []FileEvent{{Action: "modified", Path: "/a", Size: 3, SHA256: "h1"}, {Action: "modified", Path: "/a", Size: 4, SHA256: "h2"}}
	if got := s.toUpload(again); len(got) != 1 || got[0].SHA256 != "h2" {
		t.Fatalf("second: %+v", got)
	}
}
