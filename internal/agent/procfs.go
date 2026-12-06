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
func readCmdline(path string) string { return readCmdlineInto(path, make([]byte, maxCmdline)) }

// readCmdlineInto is readCmdline with the caller's buffer (the exec watcher
// reuses one: no 32 KiB allocation per exec in a fork loop).
func readCmdlineInto(path string, b []byte) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	n, _ := f.Read(b)
	b = bytes.TrimRight(b[:n], "\x00")
	return string(bytes.ReplaceAll(b, []byte{0}, []byte{' '}))
}

// Notes on an exec'd process the watcher could not read in full (the
// ProcEvent's Note). procDiff.Saw matches on noteGone: such a record's Name
// is its parent's, so it is matched by parent, never by image name.
const (
	noteNoCmdline = "exited before its command line could be read"
	noteGone      = "exited before it could be read: the name shown is its parent's"
)

// readExec reads one just-exec'd process for the exec watcher, racing its
// exit. Order matters: at exit the kernel drops the process's memory first
// (exit_mm), which empties cmdline and breaks the exe link (both read
// through mm), while stat lasts until the parent reaps it. So cmdline
// first, then exe, then stat.
//
// Whatever is gone degrades to a partial record with a Note, never to
// nothing (a fork-and-exec loop of short-lived children is what Mirai-like
// samples do): no stat means the parent comes from the fork event (forks)
// and the name from the parent. false only for kernel threads, as readProc.
func readExec(root string, pid uint32, forks *forkTable, cmdBuf []byte) (Proc, bool) {
	dir := filepath.Join(root, strconv.FormatUint(uint64(pid), 10))
	p := Proc{PID: pid}
	p.Cmdline = readCmdlineInto(filepath.Join(dir, "cmdline"), cmdBuf)
	exe, exeErr := os.Readlink(filepath.Join(dir, "exe"))
	if stat, err := os.ReadFile(filepath.Join(dir, "stat")); err == nil {
		if comm, ppid, ok := parseStat(stat); ok {
			p.Name, p.PPID = comm, ppid
		}
	}
	if exeErr == nil {
		p.Path = exe
		p.Name = filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	}
	if p.PPID == 0 && forks != nil {
		p.PPID, _ = forks.get(pid)
	}
	if pid == kthreadd || p.PPID == kthreadd {
		return Proc{}, false
	}
	switch {
	case p.Name == "" && p.Cmdline != "": // stat went between the reads
		p.Name = filepath.Base(strings.Fields(p.Cmdline)[0])
	case p.Name == "":
		p.Note, p.Name = noteGone, readName(root, p.PPID)
	case p.Cmdline == "":
		p.Note = noteNoCmdline
	}
	return p, true
}

// readName is a process's name as readProc picks it (exe basename, else
// comm), in one or two reads: the exec watcher's parent lookup, kept cheap
// so the watcher is back on the socket before the next child exits.
func readName(root string, pid uint32) string {
	if pid == 0 {
		return ""
	}
	dir := filepath.Join(root, strconv.FormatUint(uint64(pid), 10))
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		return filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	}
	comm, _ := os.ReadFile(filepath.Join(dir, "comm"))
	return strings.TrimSuffix(string(comm), "\n")
}

// linuxTreeRoot picks the roots of the Linux process tree, the counterpart of
// explorer.exe on Windows: what the analyst's own session started.
//   - "systemd" that is not PID 1 is a user manager (systemd --user); desktop
//     apps, terminals and file managers run under it on GNOME, KDE and others.
//   - "login" is a text-console session (server installs have no desktop).
func linuxTreeRoot(p Proc) bool {
	return (p.Name == "systemd" && p.PID != 1) || p.Name == "login"
}
