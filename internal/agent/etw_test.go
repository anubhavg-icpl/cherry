package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// A file is reported only when a handle that wrote to it closes; a
// read-only open, an unknown handle and a second close report nothing.
func TestFileTrackerReportsOnlyWrittenHandles(t *testing.T) {
	var ft fileTracker
	ft.create(1, `C:\a`)
	ft.create(2, `C:\b`)
	ft.write(2)
	ft.write(99) // a handle opened before the trace
	if _, ok := ft.closed(1); ok {
		t.Fatal("read-only handle reported")
	}
	if p, ok := ft.closed(2); !ok || p != `C:\b` {
		t.Fatalf("written handle: %q %v", p, ok)
	}
	if _, ok := ft.closed(2); ok {
		t.Fatal("Close after Cleanup reported twice")
	}
	ft.create(3, `C:\c`)
	ft.write(3)
	ft.create(3, `C:\d`) // FILE_OBJECT reused: a new, unwritten file
	if _, ok := ft.closed(3); ok {
		t.Fatal("a reused FILE_OBJECT inherited the old write")
	}
}

func TestDosPathMapsVolumesWithoutPrefixClashes(t *testing.T) {
	devs := map[string]string{`\Device\HarddiskVolume1`: "D:", `\Device\HarddiskVolume10`: "C:"}
	for nt, want := range map[string]string{
		`\Device\HarddiskVolume10\Users\x\a.exe`: `C:\Users\x\a.exe`,
		`\Device\HarddiskVolume1\t`:              `D:\t`,
		`\device\harddiskvolume1\t`:              `D:\t`,
		`\Device\HarddiskVolume1`:                "", // the volume itself
		`\Device\NamedPipe\x`:                    "",
	} {
		if got := dosPath(nt, devs); got != want {
			t.Errorf("%s: %q", nt, got)
		}
	}
}

// A file written then deleted before its event is handled is still
// reported, once, without content; a known file is left to the scan.
func TestFileDeletedBeforeItsEventIsReportedOnce(t *testing.T) {
	dir := t.TempDir()
	known := filepath.Join(dir, "known")
	os.WriteFile(known, []byte("x"), 0o644)
	s := newFileScanner([]FileRoot{{Dir: dir, Depth: 1}})
	s.next()
	os.Remove(known)
	ghost := filepath.Join(dir, "ghost")
	if ev, ok := s.pushed(ghost); !ok || ev.Action != "created" || ev.SHA256 != "" || ev.Note == "" {
		t.Fatalf("gone file: %+v %v", ev, ok)
	}
	if _, ok := s.pushed(ghost); ok {
		t.Fatal("reported twice")
	}
	if _, ok := s.pushed(known); ok {
		t.Fatal("a file the scanner knows must be left to the scan (deleted)")
	}
}
