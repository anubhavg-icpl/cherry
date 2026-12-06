//go:build linux

// memdump_linux.go: read a process's memory for memdump.go, from proc(5):
// /proc/<pid>/maps lists the mappings, planMaps (memdump_maps.go) picks
// them, and /proc/<pid>/mem is read at each mapping's address (pread).
// The agent is root under systemd, so ptrace access to any process is
// granted (PTRACE_MODE_ATTACH_FSCREDS); a process that exits mid-dump just
// yields what was read before.
package agent

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
)

const memdumpSupported = true

// memdumpSystemDirs: see memdumpSystemDirsLinux (memdump_maps.go).
func memdumpSystemDirs() []string { return memdumpSystemDirsLinux }

// memdumpDir is root's state dir, NOT beside the binary as on Windows: the
// binary is /usr/local/bin or /usr/bin (packaged), and /usr/local/bin is a
// watched file root (FileRoots). /var/lib is not watched.
func memdumpDir() (string, error) { return "/var/lib/cherry-agent/memdumps", nil }

func osDumpMemory(pid uint32, image string, w io.Writer, max int64) (int, error) {
	return dumpProcMem("/proc", pid, image, w, max)
}

// dumpProcMem dumps pid from the proc root (a parameter for the tests).
func dumpProcMem(root string, pid uint32, image string, w io.Writer, max int64) (int, error) {
	dir := filepath.Join(root, strconv.FormatUint(uint64(pid), 10))
	maps, err := os.ReadFile(filepath.Join(dir, "maps"))
	if err != nil {
		return 0, err
	}
	mem, err := os.Open(filepath.Join(dir, "mem"))
	if err != nil {
		return 0, err
	}
	defer mem.Close()
	buf := make([]byte, memReadChunk)
	page := uint64(os.Getpagesize())
	n := 0
	for _, m := range planMaps(parseMaps(maps), image, memdumpSystemDirsLinux, max) {
		wrote, err := copyMapping(mem, m, buf, page, w)
		if err != nil {
			return n, err
		}
		if wrote {
			n++
		}
	}
	return n, nil
}
