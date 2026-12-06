package agent

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"syscall"
	"testing"
)

// Lines as an Ubuntu 24.04 x86-64 kernel prints them for a UPX-packed ELF
// that deleted itself: the stub's file mappings, the anonymous rwx region
// it unpacks into, the heap, ld.so/libc, the kernel's pseudo-mappings.
const realMaps = `00400000-00401000 r--p 00000000 103:02 1311001                            /home/ubuntu/Desktop/temp/mirai (deleted)
00401000-00403000 r-xp 00001000 103:02 1311001                            /home/ubuntu/Desktop/temp/mirai (deleted)
00800000-00820000 rwxp 00000000 00:00 0
01a2b000-01a4c000 rw-p 00000000 00:00 0                                  [heap]
7f3c1a000000-7f3c1a028000 r--p 00000000 103:02 2097263                    /usr/lib/x86_64-linux-gnu/libc.so.6
7f3c1a028000-7f3c1a1bd000 r-xp 00028000 103:02 2097263                    /usr/lib/x86_64-linux-gnu/libc.so.6
7f3c1a300000-7f3c1a301000 r-xp 00000000 00:00 0
7f3c1a400000-7f3c1a402000 rw-s 00000000 00:01 4242                       /dev/shm/my payload
7f3c1a500000-7f3c1a501000 rw-p 00000000 00:00 0                          [anon:cfg]
7f3c1a600000-7f3c1a601000 ---p 00000000 00:00 0
7f3c1a700000-7f3c1a710000 rw-s 00000000 00:05 77                         /dev/dri/renderD128
7ffd5e3c1000-7ffd5e3e2000 rw-p 00000000 00:00 0                          [stack]
7ffd5e3f0000-7ffd5e3f4000 r--p 00000000 00:00 0                          [vvar]
7ffd5e3f4000-7ffd5e3f6000 r-xp 00000000 00:00 0                          [vdso]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]
not a maps line
00900000-00800000 r--p 00000000 00:00 0
`

func TestParseMapsKeepsPathsWithSpacesAndDeletedSuffix(t *testing.T) {
	ms := parseMaps([]byte(realMaps))
	if len(ms) != 15 {
		t.Fatalf("%d mappings, want 15 (2 malformed lines dropped): %+v", len(ms), ms)
	}
	for i, want := range []mapping{
		{0x400000, 0x401000, "r--p", "/home/ubuntu/Desktop/temp/mirai (deleted)"},
		{0x800000, 0x820000, "rwxp", ""},
		{0x1a2b000, 0x1a4c000, "rw-p", "[heap]"},
		{0x7f3c1a400000, 0x7f3c1a402000, "rw-s", "/dev/shm/my payload"},
		{0xffffffffff600000, 0xffffffffff601000, "--xp", "[vsyscall]"},
	} {
		idx := []int{0, 2, 3, 7, 14}[i]
		if ms[idx] != want {
			t.Errorf("mapping %d = %+v, want %+v", idx, ms[idx], want)
		}
	}
}

// The region plan for the dump: UPX's unpacked payload (anonymous code)
// must be in it and first; the OS's libraries and the kernel's mappings
// must not crowd the cap.
func TestPlanMapsPutsUnpackedCodeFirstAndLeavesTheOSOut(t *testing.T) {
	const main = "/home/ubuntu/Desktop/temp/mirai (deleted)"
	all := parseMaps([]byte(realMaps))
	starts := func(ms []mapping) []uint64 {
		out := []uint64{}
		for _, m := range ms {
			out = append(out, m.Start)
		}
		return out
	}
	for _, c := range []struct {
		name string
		in   []mapping
		main string
		max  int64
		want []uint64
	}{
		{"upx_payload_and_own_code_first_then_heap_then_rest_stack_last", all, main, 1 << 30, []uint64{
			0x401000, 0x800000, 0x7f3c1a300000, // executable: own code, the rwx unpack target, anonymous r-x
			0x1a2b000, 0x7f3c1a500000, // private writable anonymous: heap, named anon
			0x400000, 0x7f3c1a400000, // the rest: own headers, /dev/shm
			0x7ffd5e3c1000, // [stack]
		}},
		{"a_sample_run_by_sh_keeps_the_shell_image_but_not_libc", []mapping{
			{0x1000, 0x2000, "r-xp", "/usr/bin/dash"},
			{0x3000, 0x4000, "r-xp", "/usr/lib/x86_64-linux-gnu/libc.so.6"},
			{0x5000, 0x6000, "r-xp", "/lib64/ld-linux-x86-64.so.2"}}, "/usr/bin/dash", 1 << 20, []uint64{0x1000}},
		{"system_dirs_are_case_sensitive_on_linux", []mapping{
			{0x1000, 0x2000, "r-xp", "/home/u/Usr/lib/evil.so"},
			{0x3000, 0x4000, "r-xp", "/USR/lib/evil.so"}}, "", 1 << 20, []uint64{0x1000, 0x3000}},
		{"memfd_payload_is_kept", []mapping{{0x1000, 0x2000, "r-xp", "/memfd:x (deleted)"}}, "", 1 << 20, []uint64{0x1000}},
		{"the_cap_cuts_the_last_region", []mapping{
			{0x1000, 0x1010, "r-xp", ""}, {0x2000, 0x2010, "rw-p", ""}, {0x3000, 0x3010, "rw-p", ""}}, "", 0x18, []uint64{0x1000, 0x2000}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := planMaps(c.in, c.main, memdumpSystemDirsLinux, c.max)
			if !slices.Equal(starts(got), c.want) {
				t.Fatalf("plan %#x, want %#x", starts(got), c.want)
			}
			var total uint64
			for _, m := range got {
				total += m.size()
			}
			if total > uint64(c.max) {
				t.Fatalf("planned %d bytes over the cap %d", total, c.max)
			}
		})
	}
}

// memReader is a /proc/<pid>/mem stand-in: bytes from base, EIO on the
// pages listed, EOF (0 bytes, the process gone) at or past end.
type memReader struct {
	base, end uint64
	bad       map[uint64]bool // page numbers
	page      uint64
}

func (r memReader) byteAt(a uint64) byte { return byte(a / 7) }

func (r memReader) ReadAt(p []byte, off int64) (int, error) {
	a := uint64(off)
	for i := range p {
		switch {
		case a+uint64(i) >= r.end:
			if i == 0 {
				return 0, io.EOF
			}
			return i, io.EOF
		case r.bad[(a+uint64(i))/r.page]:
			if i == 0 {
				return 0, syscall.EIO
			}
			return i, syscall.EIO
		}
		p[i] = r.byteAt(a + uint64(i))
	}
	return len(p), nil
}

// A mapping with unreadable pages in it (a file mapping past EOF, a page
// the kernel refuses) is dumped around them, not dropped at the first EIO.
func TestCopyMappingSkipsUnreadablePagesAndStopsAtExit(t *testing.T) {
	const page = 16
	r := memReader{end: 1 << 20, page: page, bad: map[uint64]bool{2: true, 3: true}}
	var out bytes.Buffer
	wrote, err := copyMapping(r, mapping{Start: 0, End: 6 * page}, make([]byte, 64), page, &out)
	if err != nil || !wrote {
		t.Fatalf("wrote %v, err %v", wrote, err)
	}
	var want []byte
	for a := uint64(0); a < 6*page; a++ {
		if !r.bad[a/page] {
			want = append(want, r.byteAt(a))
		}
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("dumped %d bytes, want %d (pages 0,1,4,5)", out.Len(), len(want))
	}
	// The process exits mid-mapping: what was read stays, no error.
	out.Reset()
	r.end, r.bad = 40, nil
	if wrote, err := copyMapping(r, mapping{Start: 0, End: 6 * page}, make([]byte, 64), page, &out); err != nil || !wrote || out.Len() != 40 {
		t.Fatalf("exit mid-read: wrote %v, %d bytes, err %v", wrote, out.Len(), err)
	}
	// A write error is the one error returned.
	if _, err := copyMapping(r, mapping{Start: 0, End: 16}, make([]byte, 64), page, failWriter{}); err == nil {
		t.Fatal("write error swallowed")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// chooseTargets with Linux paths and the Linux system dirs: the rule is
// the same function as on Windows, fed memdumpSystemDirsLinux.
func TestChooseTargetsOnLinux(t *testing.T) {
	const dest = "/home/ubuntu/Desktop/temp"
	const sample = dest + "/mirai"
	rule := targetRule{Self: 900, Sample: sample, Dest: dest, SystemDirs: memdumpSystemDirsLinux}
	baseline := map[uint32]string{1: "systemd", 800: "gnome-shell", 900: "cherry-agent"}
	old := []Proc{{PID: 1, Name: "systemd", Path: "/usr/lib/systemd/systemd"},
		{PID: 800, PPID: 1, Name: "gnome-shell", Path: "/usr/bin/gnome-shell"},
		{PID: 900, PPID: 1, Name: "cherry-agent", Path: "/usr/local/bin/cherry-agent"}}
	pids := func(ps []Proc) []uint32 {
		out := []uint32{}
		for _, p := range ps {
			out = append(out, p.PID)
		}
		return out
	}
	for _, c := range []struct {
		name string
		cur  []Proc
		want []uint32
	}{
		// Mirai: the started process exits, its daemon child is
		// re-parented to init and runs from the unlinked file.
		{"daemonized_child_of_a_self_deleted_sample_is_a_root",
			[]Proc{{PID: 1001, PPID: 1, Name: "mirai", Path: sample + " (deleted)", Cmdline: "dvrHelper"}},
			[]uint32{1001}},
		{"the_sh_launcher_of_a_script_is_not_dumped_its_child_is",
			[]Proc{{PID: 1100, PPID: 900, Name: "dash", Path: "/usr/bin/dash", Cmdline: "/bin/sh " + sample},
				{PID: 1101, PPID: 1100, Name: "curl", Path: "/usr/bin/curl"}},
			[]uint32{1101}},
		{"new_system_process_outside_the_tree_is_not_dumped",
			[]Proc{{PID: 1200, PPID: 1, Name: "apt-check", Path: "/usr/lib/update-notifier/apt-check"},
				{PID: 1201, PPID: 1, Name: "snapd", Path: "/snap/snapd/1/usr/lib/snapd/snapd"}},
			[]uint32{}},
		{"new_process_in_a_home_dropper_path_is_dumped",
			[]Proc{{PID: 1300, PPID: 1, Name: ".x", Path: "/home/ubuntu/.local/bin/.x"},
				{PID: 1301, PPID: 1, Name: "y", Path: "/dev/shm/y"},
				{PID: 1302, PPID: 1, Name: "z", Path: "/home/ubuntu/Usr/z"}}, // not /usr: names are case-sensitive
			[]uint32{1300, 1301, 1302}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cur := append(append([]Proc(nil), old...), c.cur...)
			if got := pids(chooseTargets(baseline, cur, rule)); !slices.Equal(got, c.want) {
				t.Fatalf("targets %v, want %v", got, c.want)
			}
		})
	}
}
