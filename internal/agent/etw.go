// etw.go: the OS-independent half of the Windows kernel trace (#37);
// etw_windows.go holds the ETW calls. Tested on any OS.
//
// The kernel's FileIo events name a file only when it is opened (Create,
// with its NT path); later Write and Cleanup events carry just the
// FILE_OBJECT pointer. fileTracker joins them: a file is "written" when a
// handle that wrote to it is cleaned up (its last handle closed), the
// Windows counterpart of fanotify's close-write on Linux.
package agent

import "strings"

// fileTrackMax bounds the open-handle table: handles opened before the
// trace started never get a Cleanup we can match, and a sample opening
// files in a loop must not grow the agent without limit. Hitting it drops
// the table (some writes go unreported; the scanner still sees survivors).
const fileTrackMax = 1 << 16

type trackedFile struct {
	path  string
	wrote bool
}

// fileTracker is used from the single ETW callback thread only.
type fileTracker struct{ open map[uint64]*trackedFile }

func (t *fileTracker) create(obj uint64, path string) {
	if t.open == nil || len(t.open) >= fileTrackMax {
		t.open = map[uint64]*trackedFile{}
	}
	t.open[obj] = &trackedFile{path: path} // a reused FILE_OBJECT is a new file
}

func (t *fileTracker) write(obj uint64) {
	if f := t.open[obj]; f != nil {
		f.wrote = true
	}
}

// closed ends a handle and returns its path if it was written to.
func (t *fileTracker) closed(obj uint64) (string, bool) {
	f := t.open[obj]
	delete(t.open, obj)
	if f == nil || !f.wrote {
		return "", false
	}
	return f.path, true
}

// dosPath maps an NT path (\Device\HarddiskVolume3\Users\x) to a drive
// path (C:\Users\x) through devs, device -> drive as QueryDosDevice gives
// it. "" when no drive matches (network, named pipes, volume shadows).
func dosPath(nt string, devs map[string]string) string {
	for dev, drive := range devs {
		// the separator check keeps HarddiskVolume1 from matching ...Volume10
		if len(nt) > len(dev) && nt[len(dev)] == '\\' && strings.EqualFold(nt[:len(dev)], dev) {
			return drive + nt[len(dev):]
		}
	}
	return ""
}
