// sources.go: the OS-facing seams of the guest agent.
//
// Everything that touches the guest OS (process table, TCP table, registry or
// autostart files) sits behind these three interfaces so the diffing, tree building and payload
// shaping in collect.go run, and are tested, on any OS with fakes. The real
// implementations are sys_windows.go / registry_windows.go and sys_linux.go
// (procfs.go, persist.go); sys_other.go only lets the package compile elsewhere.
package agent

import (
	"context"
	"net/netip"
)

// Proc is one row of the process table. Name is the image name as Windows
// reports it ("explorer.exe"); Path and Cmdline are empty when the agent is
// not allowed to read them (protected processes).
type Proc struct {
	PID, PPID uint32
	Name      string
	Path      string
	Cmdline   string
	// Note is set by the Linux exec watcher on a process it could not read
	// in full (readExec): it exited first; or on a fork-only child or a
	// rename of the sample's processes (lineage.go). Empty everywhere else.
	Note string
	// kind: which watcher record this is (lineage.go); kindExec for polls.
	kind procKind
}

// Conn is one TCP table row (v4 and v6). State uses the names PowerShell's
// Get-NetTCPConnection printed ("Established", "TimeWait", ...) because the
// host stores and shows them verbatim.
type Conn struct {
	LocalAddr, RemoteAddr netip.Addr
	LocalPort, RemotePort uint16
	State                 string
	PID                   uint32
}

// RegValue is one value under a watched persistence key. Value is always
// text: DWORDs decimal, binary hex, multi-strings newline-joined.
type RegValue struct {
	Path, Name, Value string
}

type ProcSource interface{ Processes() ([]Proc, error) }
type NetSource interface{ Conns() ([]Conn, error) }
type RegSource interface{ Values() ([]RegValue, error) }

// FileWatch pushes each regular file closed after writing, on the
// filesystems of roots (filewatch.go); the caller filters by root. An
// error means "unavailable here": the scanner alone.
type FileWatch interface {
	Watch(ctx context.Context, roots []FileRoot, fn func(path string)) error
}

// ExecSource pushes each process start as it happens (execwatch.go), with
// its parent as read at that moment (zero Proc if already gone). Watch
// blocks until ctx ends; an error means "unavailable here: poll only".
type ExecSource interface {
	Watch(ctx context.Context, fn func(p, parent Proc)) error
}

// Sources bundles the three observers. Reg is the persistence observer: the
// registry on Windows, autostart files on Linux (persist.go); both produce
// RegValue rows so the host sees one event type.
type Sources struct {
	Procs ProcSource
	Net   NetSource
	Reg   RegSource
	// TreeRoot picks the roots of the proctree (the analyst's session);
	// nil means Windows: every explorer.exe.
	TreeRoot func(Proc) bool
	// Execs, when set, reports processes too short-lived for the poller
	// (#36); nil = polling only. On Linux it is also a lineageSource
	// (lineage.go): fork-only children and renames of the sample.
	Execs ExecSource
	// FileWrites, when set, reports files written between two scans (#36);
	// nil = the scanner only.
	FileWrites FileWatch
}
