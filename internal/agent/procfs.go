// procfs.go: the Linux process table, read straight from /proc.
//
// No build tag: readProcs takes the proc root as an argument so it is tested
// against a fixture tree on any OS (and against the live /proc on Linux).
//
// Field choices (they feed the same wire payload as Windows, see collect.go):
//   - Name is the basename of /proc/<pid>/exe when readable, else comm.
//     comm is truncated to 15 bytes and is whatever the process set via
//     prctl, so the exe name is the more honest one for a sample.
//   - Path keeps the kernel's " (deleted)" suffix: a sample that deletes its
//     own file after starting is exactly what the analyst needs to see.
//   - Unreadable fields (races with exit) degrade to "", never fail the
//     table: a partial table beats no table.
//   - GUARD: kernel threads (kthreadd, PID 2, and its children) are left out.
//     kworkers rename themselves (comm) to the work queue they serve, many
//     times a second, so each rename read as a new process and flooded the
//     feed (seen in the Linux e2e). User space cannot create kernel threads.
package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// maxCmdline bounds one process's command line; argv can be up to ~2 MB.
const maxCmdline = 32 << 10

// kthreadd is the parent of every kernel thread (Linux fixes it as PID 2).
const kthreadd = 2

func readProcs(root string) ([]Proc, error) {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []Proc
	for _, e := range ents {
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil || !e.IsDir() {
			continue
		}
		if p, ok := readProc(root, uint32(pid)); ok {
			out = append(out, p)
		}
	}
	return out, nil
}

// readProc reads one process; false when it is gone or a kernel thread.
func readProc(root string, pid uint32) (Proc, bool) {
	dir := filepath.Join(root, strconv.FormatUint(uint64(pid), 10))
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return Proc{}, false // exited before we got here
	}
	comm, ppid, ok := parseStat(stat)
	if !ok || pid == kthreadd || ppid == kthreadd {
		return Proc{}, false
	}
	p := Proc{PID: pid, PPID: ppid, Name: comm}
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		p.Path = exe
		p.Name = filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	}
	p.Cmdline = readCmdline(filepath.Join(dir, "cmdline"))
	return p, true
}

// parseStat reads comm and ppid from /proc/<pid>/stat: "pid (comm) S ppid ...".
// comm may itself contain spaces and parentheses, so it spans from the first
// '(' to the LAST ')' (proc(5)).
func parseStat(b []byte) (comm string, ppid uint32, ok bool) {
	open, end := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if open < 0 || end < open {
		return "", 0, false
	}
	f := strings.Fields(string(b[end+1:])) // state ppid ...
	if len(f) < 2 {
		return "", 0, false
	}
	pp, err := strconv.ParseUint(f[1], 10, 32)
	if err != nil {
		return "", 0, false
	}
	return string(b[open+1 : end]), uint32(pp), true
}

// readCmdline joins argv (NUL-separated, proc(5)) with spaces, as the Windows
// command line would read. Kernel threads have an empty file.
func readCmdline(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b := make([]byte, maxCmdline)
	n, _ := f.Read(b)
	b = bytes.TrimRight(b[:n], "\x00")
	return string(bytes.ReplaceAll(b, []byte{0}, []byte{' '}))
}

// linuxTreeRoot picks the roots of the Linux process tree, the counterpart of
// explorer.exe on Windows: what the analyst's own session started.
//   - "systemd" that is not PID 1 is a user manager (systemd --user); desktop
//     apps, terminals and file managers run under it on GNOME, KDE and others.
//   - "login" is a text-console session (server installs have no desktop).
func linuxTreeRoot(p Proc) bool {
	return (p.Name == "systemd" && p.PID != 1) || p.Name == "login"
}
