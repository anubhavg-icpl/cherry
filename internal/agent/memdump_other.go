//go:build !windows

// memdump_other.go: no process memory dumps off Windows (memdump.go). The
// Linux agent could read /proc/<pid>/mem one day; until then autorun
// sessions there simply have no "memdump" events.
package agent

import (
	"errors"
	"io"
)

const memdumpSupported = false

func osDumpMemory(uint32, string, io.Writer, int64) (int, error) {
	return 0, errors.New("memdump: Windows only")
}

func memdumpSystemDirs() []string { return nil }
