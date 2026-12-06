// memdump_maps.go: the Linux half of memdump.go's region choice, portable so
// it is tested on any OS: parse /proc/<pid>/maps (proc(5)) and pick the
// mappings to dump. memdump_linux.go does the reads (/proc/<pid>/mem).
//
// Same contract as planRegions (the Windows plan): readable memory only;
// executable first, then private writable anonymous memory, then the rest,
// each by address; at most max bytes, the last region cut to fit. Linux
// specifics, and why:
//   - Anonymous executable memory is tier 0 on purpose: a UPX-packed ELF
//     (Mirai builds usually are) unpacks into an anonymous rwx or r-x
//     mapping, so the payload YARA must see lives there, not in the file.
//   - File-backed mappings under the system dirs (memdumpSystemDirsLinux:
//     libc, ld.so, locale-archive) are left out, as %SystemRoot%'s modules
//     are on Windows, EXCEPT the process's own executable: a sample run by
//     /bin/sh, or a deleted sample (" (deleted)" suffix, which proc(5) keeps
//     in maps exactly as in /proc/<pid>/exe), keeps its image.
//   - [vvar], [vvar_vclock], [vsyscall], [vdso] are the kernel's, identical
//     everywhere; device mappings (/dev/*, e.g. a GPU's) can fault or be
//     huge. All skipped. /dev/shm and /dev/zero are ordinary memory: kept.
//   - [stack] goes last: argv/env and return addresses, rarely a payload.
package agent

import (
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
)

// mapping is one line of /proc/<pid>/maps.
type mapping struct {
	Start, End uint64
	Perms      string // "r-xp": read, write, exec, p(rivate) or s(hared)
	Path       string // "" for anonymous memory; [heap], [stack], a file (maybe " (deleted)")
}

func (m mapping) size() uint64 { return m.End - m.Start }

// parseMaps reads /proc/<pid>/maps. A line is
//
//	start-end perms offset dev inode [pathname]
//
// in hex for start/end; pathname may contain spaces (it runs to the end of
// the line, after the fixed fields' padding). Malformed lines are skipped.
func parseMaps(b []byte) []mapping {
	var out []mapping
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		dash := strings.IndexByte(f[0], '-')
		if dash < 0 || len(f[1]) != 4 {
			continue
		}
		start, err1 := strconv.ParseUint(f[0][:dash], 16, 64)
		end, err2 := strconv.ParseUint(f[0][dash+1:], 16, 64)
		if err1 != nil || err2 != nil || end <= start {
			continue
		}
		m := mapping{Start: start, End: end, Perms: f[1]}
		if len(f) > 5 {
			// The path starts at the 6th field and keeps its inner spaces.
			rest := line
			for range 5 { // skip a field and the blanks before it
				rest = strings.TrimLeft(rest, " \t")
				rest = rest[strings.IndexAny(rest, " \t"):] // found: a 6th field follows
			}
			m.Path = strings.TrimLeft(rest, " \t")
		}
		out = append(out, m)
	}
	return out
}

// kernelMapping names the kernel's own pseudo-mappings.
var kernelMapping = map[string]bool{"[vvar]": true, "[vvar_vclock]": true, "[vsyscall]": true, "[vdso]": true}

func trimDeleted(p string) string { return strings.TrimSuffix(p, " (deleted)") }

func (m mapping) anonymous() bool {
	return m.Path == "" || m.Path == "[heap]" || strings.HasPrefix(m.Path, "[anon")
}

// mapTier orders the plan; see the file comment.
func (m mapping) tier() int {
	switch {
	case m.Path == "[stack]":
		return 3
	case m.Perms[2] == 'x':
		return 0
	case m.Perms[1] == 'w' && m.Perms[3] == 'p' && m.anonymous():
		return 1
	}
	return 2
}

// planMaps picks and orders the mappings to dump, at most max bytes in all.
// mainImage is the process's executable (Proc.Path, maybe " (deleted)");
// sysDirs are the dirs whose files are the OS's (memdumpSystemDirsLinux).
func planMaps(maps []mapping, mainImage string, sysDirs []string, max int64) []mapping {
	main := trimDeleted(mainImage)
	var pick []mapping
	for _, m := range maps {
		if m.size() == 0 || len(m.Perms) != 4 || m.Perms[0] != 'r' || kernelMapping[m.Path] {
			continue
		}
		if strings.HasPrefix(m.Path, "/") {
			file := trimDeleted(m.Path)
			if strings.HasPrefix(file, "/dev/") && !strings.HasPrefix(file, "/dev/shm/") && file != "/dev/zero" {
				continue
			}
			if file != main && underAny(file, sysDirs) {
				continue
			}
		}
		pick = append(pick, m)
	}
	sort.SliceStable(pick, func(i, j int) bool {
		if ti, tj := pick[i].tier(), pick[j].tier(); ti != tj {
			return ti < tj
		}
		return pick[i].Start < pick[j].Start
	})
	var out []mapping
	left := uint64(max)
	for _, m := range pick {
		if left == 0 {
			break
		}
		if m.size() > left {
			m.End = m.Start + left
		}
		left -= m.size()
		out = append(out, m)
	}
	return out
}

const (
	memReadChunk   = 1 << 20
	memBadPagesMax = 1024 // unreadable pages probed per mapping before it is abandoned
)

// copyMapping writes the readable bytes of m from mem (/proc/<pid>/mem) to
// w; true when it wrote any. pread on /proc/<pid>/mem fails with EIO at a
// page that cannot be read (a file mapping past the file's end, a page
// the kernel refuses): the bytes before it are kept, that one page is
// skipped and the read goes on after it, at most memBadPagesMax times. EOF
// (0 bytes, no error from the kernel: the process's memory is gone, it
// exited) ends the mapping. Only a write error is returned.
func copyMapping(mem io.ReaderAt, m mapping, buf []byte, page uint64, w io.Writer) (bool, error) {
	if m.Start >= 1<<63 { // not a user address; ReadAt takes an int64
		return false, nil
	}
	wrote, bad := false, 0
	for off := m.Start; off < m.End; {
		size := min(uint64(len(buf)), m.End-off)
		got, err := mem.ReadAt(buf[:size], int64(off))
		if got > 0 {
			if _, werr := w.Write(buf[:got]); werr != nil {
				return wrote, werr
			}
			wrote = true
		}
		off += uint64(got)
		switch {
		case uint64(got) == size:
			continue
		case err == nil, errors.Is(err, io.EOF):
			return wrote, nil
		}
		if bad++; bad > memBadPagesMax {
			return wrote, nil
		}
		off = (off/page + 1) * page // past the page that failed
	}
	return wrote, nil
}

// memdumpSystemDirsLinux are the Linux image locations that make a new
// process "the OS's" unless it is in the sample tree (chooseTargets), and
// whose files' mappings planMaps leaves out. Portable (not in
// memdump_linux.go) so the Linux rule is tested on any OS.
var memdumpSystemDirsLinux = []string{"/usr", "/lib", "/lib32", "/lib64", "/bin", "/sbin", "/snap"}
