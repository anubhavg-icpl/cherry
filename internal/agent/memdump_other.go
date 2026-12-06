//go:build !windows && !linux

// memdump_other.go: no process memory dumps off Windows and Linux
// (memdump.go); autorun sessions elsewhere simply have no "memdump" events.
package agent

import (
	"errors"
	"io"
)

const memdumpSupported = false

var errNoMemdump = errors.New("memdump: Windows and Linux only")

func osDumpMemory(uint32, string, io.Writer, int64) (int, error) { return 0, errNoMemdump }

func memdumpSystemDirs() []string { return nil }

func memdumpDir() (string, error) { return "", errNoMemdump }
