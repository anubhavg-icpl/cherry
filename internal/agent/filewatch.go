// filewatch.go: file writes pushed by the kernel (#36), beside the scanner.
//
// The scanner (files.go) sees a file only if it still exists at a scan,
// every FileEvery (5 s): a dropper that writes a payload, runs it and
// deletes it within that window left no trace. On Linux the agent (root)
// also marks each watched filesystem with fanotify (fanotify(7), Linux 5.9+
// for FAN_REPORT_DFID_NAME) and gets an event when a written file is
// closed; it hashes and uploads the file at once, while it still exists.
//
// Both feed one fileScanner (pushed, under its lock), so a file is never
// reported twice, and a pushed file the sample then deletes shows up as
// "deleted" at the next scan: the analyst sees created, then deleted.
//
// This file is the OS-independent half (wire parser, root filter), tested
// anywhere; the fanotify calls are filewatch_linux.go.
package agent

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"
)

// Wire layout from include/uapi/linux/fanotify.h.
const (
	fanMetadataLen   = 24 // struct fanotify_event_metadata
	fanInfoDFIDName  = 2  // FAN_EVENT_INFO_TYPE_DFID_NAME
	fanQOverflow     = 0x4000
	fanInfoHeaderLen = 4  // struct fanotify_event_info_header
	fanFIDHeaderLen  = 20 // header + __kernel_fsid_t + handle_bytes + handle_type
)

// fanEvent is one event: the parent directory's file handle plus the name.
type fanEvent struct {
	Mask       uint64
	PID        int32
	FSID       [8]byte
	HandleType int32
	Handle     []byte
	Name       string
}

// parseFanotify splits one read() of a FAN_REPORT_DFID_NAME group into
// events; overflow markers and records without a name are dropped.
func parseFanotify(b []byte) []fanEvent {
	le := binary.LittleEndian // host order; Cherry guests are little-endian
	var out []fanEvent
	for len(b) >= fanMetadataLen {
		evLen, metaLen := int(le.Uint32(b[0:4])), int(le.Uint16(b[6:8]))
		if evLen < fanMetadataLen || evLen > len(b) || metaLen < fanMetadataLen || metaLen > evLen {
			break
		}
		ev := fanEvent{Mask: le.Uint64(b[8:16]), PID: int32(le.Uint32(b[20:24]))}
		for info := b[metaLen:evLen]; len(info) >= fanInfoHeaderLen; {
			typ, n := info[0], int(le.Uint16(info[2:4]))
			if n < fanInfoHeaderLen || n > len(info) {
				break
			}
			if typ == fanInfoDFIDName && n >= fanFIDHeaderLen {
				hb := int(le.Uint32(info[12:16]))
				if fanFIDHeaderLen+hb <= n {
					copy(ev.FSID[:], info[4:12])
					ev.HandleType = int32(le.Uint32(info[16:20]))
					ev.Handle = append([]byte(nil), info[fanFIDHeaderLen:fanFIDHeaderLen+hb]...)
					name := info[fanFIDHeaderLen+hb : n]
					if i := bytes.IndexByte(name, 0); i >= 0 {
						name = name[:i]
					}
					ev.Name = string(name)
				}
			}
			info = info[n:]
		}
		if ev.Mask&fanQOverflow == 0 && ev.Name != "" && ev.Name != "." && ev.Handle != nil {
			out = append(out, ev)
		}
		b = b[evLen:]
	}
	return out
}

// underRoots applies the scanner's rule to one path: inside a root, its
// directory no deeper than the root's Depth, no skipped directory on the
// way. A pushed event outside it is ignored, as the scanner would.
func underRoots(p string, roots []FileRoot) bool {
	p = filepath.Clean(p)
	for _, r := range roots {
		root := filepath.Clean(r.Dir)
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		dirs := strings.Split(rel, string(filepath.Separator))
		dirs = dirs[:len(dirs)-1]
		if len(dirs) > r.Depth {
			continue
		}
		ok := true
		for _, d := range dirs {
			if skipped(d, r.Skip) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
