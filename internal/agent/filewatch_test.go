package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// fanRecord builds one event as the kernel writes it for a
// FAN_REPORT_DFID_NAME group (fanotify.h): metadata, then a DFID_NAME
// info record (fsid, file handle, NUL-terminated name, padded).
func fanRecord(mask uint64, pid int32, handle []byte, name string) []byte {
	le := binary.LittleEndian
	info := make([]byte, fanFIDHeaderLen+len(handle)+len(name)+1)
	info[0] = fanInfoDFIDName
	copy(info[4:12], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	le.PutUint32(info[12:], uint32(len(handle)))
	le.PutUint32(info[16:], 0x81) // FILEID_INO32_GEN-ish: opaque to us
	copy(info[fanFIDHeaderLen:], handle)
	copy(info[fanFIDHeaderLen+len(handle):], name)
	for len(info)%4 != 0 {
		info = append(info, 0)
	}
	le.PutUint16(info[2:], uint16(len(info)))
	meta := make([]byte, fanMetadataLen)
	le.PutUint32(meta[0:], uint32(fanMetadataLen+len(info)))
	meta[4] = 3 // FANOTIFY_METADATA_VERSION
	le.PutUint16(meta[6:], fanMetadataLen)
	le.PutUint64(meta[8:], mask)
	le.PutUint32(meta[16:], ^uint32(0)) // FAN_NOFD
	le.PutUint32(meta[20:], uint32(pid))
	return append(meta, info...)
}

func TestParseFanotifyReadsHandleAndName(t *testing.T) {
	var b []byte
	b = append(b, fanRecord(0x8, 77, []byte{9, 9, 9, 9, 9, 9, 9, 9}, "payload.bin")...)
	b = append(b, fanRecord(fanQOverflow, 0, []byte{1}, "x")...) // overflow marker
	b = append(b, fanRecord(0x8, 78, []byte{7, 7, 7, 7}, "")...) // no name: not a file event
	b = append(b, fanRecord(0x8, 79, []byte{5, 5, 5, 5}, "b")...)
	b = append(b, 1, 2, 3) // truncated tail
	evs := parseFanotify(b)
	if len(evs) != 2 || evs[0].Name != "payload.bin" || evs[0].PID != 77 || len(evs[0].Handle) != 8 || evs[0].HandleType != 0x81 ||
		evs[0].FSID != [8]byte{1, 2, 3, 4, 5, 6, 7, 8} || evs[1].Name != "b" || len(evs[1].Handle) != 4 {
		t.Fatalf("events: %+v", evs)
	}
}

// Pushed events obey the scanner's roots: depth and skipped folders.
func TestUnderRootsMatchesTheScanner(t *testing.T) {
	roots := []FileRoot{{Dir: "/tmp", Depth: 1}, {Dir: "/home/u", Depth: 4, Skip: []string{".cache"}}}
	for p, want := range map[string]bool{
		"/tmp/a":                 true,
		"/tmp/x/a":               true,
		"/tmp/x/y/a":             false, // deeper than Depth 1
		"/home/u/.config/x/y":    true,
		"/home/u/.cache/fx/blob": false, // skipped
		"/home/u/.CACHE/blob":    false, // case-insensitive, as the scanner
		"/etc/passwd":            false,
		"/tmpfoo/a":              false, // a prefix is not a parent
		"/tmp":                   false,
	} {
		if got := underRoots(p, roots); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}

// fakeWrites pushes paths on demand, as fanotify would on close-write.
type fakeWrites struct{ push chan string }

func (f fakeWrites) Watch(ctx context.Context, _ []FileRoot, fn func(string)) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case p := <-f.push:
			fn(p)
		}
	}
}

// #36: a file written and deleted between two scans is reported as
// created and uploaded while it exists, then reported deleted by the next
// scan; the scan does not report it as created a second time.
func TestFileWrittenAndDeletedBetweenScansIsCaught(t *testing.T) {
	h := newHost(t, makeZip(t, map[string]string{"sample.exe": "MZ sample"}))
	watch := t.TempDir()
	fw := fakeWrites{push: make(chan string)}
	a, err := New(Config{
		BaseURL: h.srv.URL, Dest: filepath.Join(watch, "Desktop", "temp"),
		Sources:  Sources{Procs: &fakeSrc{}, Net: &fakeSrc{}, Reg: &fakeSrc{}, FileWrites: fw},
		Files:    []FileRoot{{Dir: watch, Depth: 4}},
		PollIdle: 5 * time.Millisecond, PollActive: 5 * time.Millisecond, TreeEvery: time.Hour,
		SniffEvery: time.Hour, FileEvery: 600 * time.Millisecond, Logf: t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	h.session.Store("s1")
	waitFor(t, "the baseline scan", func() bool {
		_, err := os.Stat(filepath.Join(watch, "Desktop", "temp", "sample.exe"))
		return err == nil
	})
	time.Sleep(100 * time.Millisecond)
	payload := filepath.Join(watch, "stage2")
	os.WriteFile(payload, []byte("ELF stage two"), 0o755)
	fw.push <- payload
	waitFor(t, "the upload", func() bool { h.mu.Lock(); defer h.mu.Unlock(); return string(h.drops[payload]) == "ELF stage two" })
	os.Remove(payload) // gone long before the next scan
	fw.push <- filepath.Join(watch, "..", "outside")
	waitFor(t, "created then deleted", func() bool { return h.count("file") >= 2 })
	time.Sleep(700 * time.Millisecond) // one more scan: nothing new
	var actions []string
	h.mu.Lock()
	for _, b := range h.posts["file"] {
		var evs []FileEvent
		json.Unmarshal(b, &evs)
		for _, e := range evs {
			actions = append(actions, e.Action+" "+filepath.Base(e.Path)+" "+e.SHA256[:min(8, len(e.SHA256))])
		}
	}
	h.mu.Unlock()
	want := []string{"created stage2 " + hexsum("ELF stage two")[:8], "deleted stage2 "}
	if len(actions) != 2 || actions[0] != want[0] || actions[1] != want[1] {
		t.Fatalf("file events: %q", actions)
	}
}

// Before the first scan there is no baseline: a write then is the agent's
// own setup (the extracted sample), not the sample's, so it is not pushed.
// An unchanged file the scanner already has is not pushed either.
func TestPushedNeedsTheBaselineAndAChange(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a")
	os.WriteFile(p, []byte("x"), 0o644)
	s := newFileScanner([]FileRoot{{Dir: dir, Depth: 1}})
	if _, ok := s.pushed(p); ok {
		t.Fatal("pushed before the baseline")
	}
	s.next() // baseline: a is known
	if _, ok := s.pushed(p); ok {
		t.Fatal("unchanged file pushed")
	}
	os.WriteFile(p, []byte("xy"), 0o644)
	if ev, ok := s.pushed(p); !ok || ev.Action != "modified" {
		t.Fatalf("modified file: %+v %v", ev, ok)
	}
}
