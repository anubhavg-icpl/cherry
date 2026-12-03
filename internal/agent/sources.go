// sources.go: the OS-facing seams of the guest agent.
//
// Everything that touches Windows (process table, TCP table, registry) sits
// behind these three interfaces so the diffing, tree building and payload
// shaping in collect.go run, and are tested, on any OS with fakes. The real
// implementations are sys_windows.go / registry_windows.go; sys_other.go only
// exists so the package compiles (and `go test` runs) off Windows.
package agent

import "net/netip"

// Proc is one row of the process table. Name is the image name as Windows
// reports it ("explorer.exe"); Path and Cmdline are empty when the agent is
// not allowed to read them (protected processes).
type Proc struct {
	PID, PPID uint32
	Name      string
	Path      string
	Cmdline   string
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

// Sources bundles the three observers.
type Sources struct {
	Procs ProcSource
	Net   NetSource
	Reg   RegSource
}
