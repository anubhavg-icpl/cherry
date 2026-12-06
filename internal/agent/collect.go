// collect.go: diffing and payload shaping for the four event types the host
// reads (proctree, proc, reg, net). Pure functions plus tiny stateful differs;
// no OS calls (see sources.go).
//
// Payload field names are a wire contract with internal/analysis/enrich.go
// (procCard, regCard, netCard, flatten) and are kept byte-identical to what
// the PowerShell script sent: ProcessName, Id, Path, ParentProcessName,
// ParentProcessId, CommandLine / PSPath, Name, Value / LocalAddress ...
// OwningProcessName, HostName / name, pid, cmdline, childs. Change both sides
// together. Empty optional fields are omitted: the host treats missing, null
// and "" identically.
//
// Semantics inherited from the script: the first sample of proc/reg/net is a
// silent baseline (everything already running is not "new"), and each tick is
// diffed against the previous tick only, so a connection whose State changes
// is reported again.
package agent

import (
	"net/netip"
	"strings"
	"sync"
)

// === proc ===

// ProcEvent is one new process. ProcessName has no ".exe" because
// PowerShell's Get-Process.Name (what the script sent) never had one.
type ProcEvent struct {
	ProcessName       string `json:"ProcessName"`
	Id                uint32 `json:"Id"`
	Path              string `json:"Path,omitempty"`
	ParentProcessName string `json:"ParentProcessName,omitempty"`
	ParentProcessId   uint32 `json:"ParentProcessId,omitempty"`
	CommandLine       string `json:"CommandLine,omitempty"`
	// Note: why the record is partial (Linux exec watcher, readExec). Not
	// read by internal/analysis; it stays in the stored event for replay.
	Note string `json:"Note,omitempty"`
}

func baseName(exe string) string {
	if len(exe) > 4 && strings.EqualFold(exe[len(exe)-4:], ".exe") {
		return exe[:len(exe)-4]
	}
	return exe
}

type procKey struct {
	pid  uint32
	name string
	path string
}

// procDiff is shared by the poller and the exec watcher (#36, #37), hence mu.
//
// The two see a process at different moments, so they are matched by PID
// and image name, never by path: an exec event can arrive after the
// process exited (ETW buffers, ~1 s), with no path, while a poll caught it
// alive with one (seen reporting it twice on Windows Server 2025), or a
// poll caught it exiting and read neither path nor command line (seen
// dropping the exec event, which has the command line).
type procDiff struct {
	mu     sync.Mutex
	seen   map[procKey]bool // the last poll, plus exec reports: what New diffs against
	pushed map[procKey]bool // exec reports since the last New: carried one poll further
	ident  map[uint32]procIdent
	prev   map[uint32]procIdent // the poll before: an exec event can be a poll late
	primed bool
}

// procIdent is what a poll or exec report knew about a PID.
type procIdent struct {
	name    string
	withCmd bool // its command line was read: a report with it is complete
	ppid    uint32
}

// sameImage compares image names; the NT kernel's ImageFileName is cut to
// 14 characters (EPROCESS.ImageFileName, UCHAR[15]), Toolhelp's is not.
func sameImage(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	return strings.EqualFold(a, b) || (len(a) >= 14 && len(b) >= len(a) && strings.EqualFold(b[:len(a)], a))
}

// Saw records a process the exec watcher reported. True means report it:
// the baseline exists and no poll (this one or the last) nor exec report
// already has it as complete as this one. It is added to seen so a poll
// that still finds it alive does not report it again.
//
// Partial records (Linux, readExec) match differently:
//   - no command line: any earlier record of that PID and image already
//     said as much. Linux comm is cut to 15 bytes, which sameImage's
//     14-character prefix rule covers.
//   - noteGone: Name is the PARENT's, so the image cannot match; the PID
//     plus the parent from the fork event identify it instead (a second
//     exec of the same gone PID, e.g. systemd-executor then the unit).
//     A PID reused under the same parent within two polls would be
//     dropped: rarer than the duplicate it prevents.
//   - kindForked (lineage.go): Name is the comm the child runs under, but
//     the poller names it by its executable (its parent's); it is matched,
//     and recorded, under pollName, so a poll of the same PID neither
//     suppresses a first fork record wrongly nor repeats one: one card per
//     PID. kindRenamed records never come here (agent.go).
func (d *procDiff) Saw(p Proc) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.primed {
		return false
	}
	name := pollName(p)
	for _, m := range []map[uint32]procIdent{d.ident, d.prev} {
		id, ok := m[p.PID]
		if !ok {
			continue
		}
		switch {
		case p.kind == kindForked:
			if sameImage(id.name, name) {
				return false
			}
		case p.Note == noteGone:
			if p.PPID != 0 && id.ppid == p.PPID {
				return false
			}
		case p.Cmdline == "":
			if sameImage(id.name, p.Name) {
				return false
			}
		case id.withCmd && sameImage(id.name, p.Name):
			return false
		}
	}
	k := procKey{p.PID, name, p.Path}
	d.seen[k] = true
	if d.pushed == nil {
		d.pushed = map[procKey]bool{}
	}
	d.pushed[k] = true
	d.ident[p.PID] = procIdent{name, p.Cmdline != "", p.PPID}
	return true
}

// ready reports whether the baseline poll has been taken.
func (d *procDiff) ready() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.primed
}

// procEventOf shapes one exec'd process like the poller does.
func procEventOf(p, parent Proc) ProcEvent {
	ev := ProcEvent{ProcessName: baseName(p.Name), Id: p.PID, Path: p.Path, CommandLine: p.Cmdline, Note: p.Note}
	if parent.PID != 0 && parent.PID == p.PPID {
		ev.ParentProcessName, ev.ParentProcessId = baseName(parent.Name), parent.PID
	}
	return ev
}

// New returns events for processes absent from the previous call. The set is
// replaced wholesale each call, so a recycled PID with a new image is new.
func (d *procDiff) New(cur []Proc) []ProcEvent {
	d.mu.Lock()
	defer d.mu.Unlock()
	next := make(map[procKey]bool, len(cur))
	byPID := make(map[uint32]Proc, len(cur))
	ident := make(map[uint32]procIdent, len(cur))
	for _, p := range cur {
		next[procKey{p.PID, p.Name, p.Path}] = true
		byPID[p.PID] = p
		ident[p.PID] = procIdent{p.Name, p.Cmdline != "", p.PPID}
	}
	// A poll's /proc read can start before an exec or fork report and
	// finish after it: that snapshot lacks the process, and without the
	// carry-over the NEXT poll, which has it, would report it a second
	// time. Each report is therefore kept in seen for one more poll.
	for k := range d.pushed {
		next[k] = true
	}
	d.pushed = nil
	prev, primed := d.seen, d.primed
	d.seen, d.primed = next, true
	d.prev, d.ident = d.ident, ident
	if !primed {
		return nil
	}
	var out []ProcEvent
	for _, p := range cur {
		if prev[procKey{p.PID, p.Name, p.Path}] {
			continue
		}
		ev := ProcEvent{ProcessName: baseName(p.Name), Id: p.PID, Path: p.Path, CommandLine: p.Cmdline}
		if par, ok := byPID[p.PPID]; ok && p.PPID != 0 {
			ev.ParentProcessName, ev.ParentProcessId = baseName(par.Name), par.PID
		}
		// The script dropped WMI provider hosts: they spawn on every query the
		// script itself makes and would flood the feed with agent noise.
		if ev.ProcessName == "WmiPrvSE" && ev.ParentProcessName == "svchost" {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// === proctree ===

// TreeNode is the nested shape enrich.go's flatten() walks. Childs must
// marshal as [] not null, so it is always non-nil.
type TreeNode struct {
	Name    string     `json:"name"`
	PID     uint32     `json:"pid"`
	Cmdline string     `json:"cmdline,omitempty"`
	Childs  []TreeNode `json:"childs"`
}

// windowsTreeRoot: explorer.exe, as the script did.
func windowsTreeRoot(p Proc) bool { return strings.EqualFold(p.Name, "explorer.exe") }

// buildTree returns the subtrees rooted at every process isRoot accepts (the
// desktop session): the analyst cares about what it spawned, not the OS.
func buildTree(procs []Proc, isRoot func(Proc) bool) []TreeNode {
	if isRoot == nil {
		isRoot = windowsTreeRoot
	}
	kids := map[uint32][]Proc{}
	for _, p := range procs {
		if p.PPID != 0 && p.PPID != p.PID {
			kids[p.PPID] = append(kids[p.PPID], p)
		}
	}
	// visited guards against PID-reuse cycles (a parent exited, its PID was
	// reused by one of its own descendants): an unbounded walk would never end.
	visited := map[uint32]bool{}
	var node func(Proc) TreeNode
	node = func(p Proc) TreeNode {
		visited[p.PID] = true
		n := TreeNode{Name: p.Name, PID: p.PID, Cmdline: p.Cmdline, Childs: []TreeNode{}}
		for _, c := range kids[p.PID] {
			if !visited[c.PID] {
				n.Childs = append(n.Childs, node(c))
			}
		}
		return n
	}
	var roots []TreeNode
	for _, p := range procs {
		if isRoot(p) && !visited[p.PID] {
			roots = append(roots, node(p))
		}
	}
	return roots
}

// === reg ===

// RegEvent: PSPath is kept as the field name the host reads, though the value
// is a plain "HKEY_LOCAL_MACHINE\..." path rather than a PowerShell provider path.
type RegEvent struct {
	PSPath string `json:"PSPath"`
	Name   string `json:"Name"`
	Value  string `json:"Value"`
}

type regDiff struct {
	seen   map[RegValue]bool
	primed bool
}

// New returns values that are new or whose data changed since the last call.
func (d *regDiff) New(cur []RegValue) []RegEvent {
	next := make(map[RegValue]bool, len(cur))
	for _, v := range cur {
		next[v] = true
	}
	prev, primed := d.seen, d.primed
	d.seen, d.primed = next, true
	if !primed {
		return nil
	}
	var out []RegEvent
	for _, v := range cur {
		if !prev[v] {
			out = append(out, RegEvent{PSPath: v.Path, Name: v.Name, Value: v.Value})
		}
	}
	return out
}

// === net ===

// NetEvent is comparable on purpose: it doubles as the diff key, so any field
// change (State, owner) re-reports the connection, as Compare-Object did.
// HostName is never sent: the script took it from the Windows DNS client cache,
// which has no stable API; the host shows the remote IP instead.
type NetEvent struct {
	LocalAddress      string `json:"LocalAddress"`
	LocalPort         uint16 `json:"LocalPort"`
	RemoteAddress     string `json:"RemoteAddress"`
	RemotePort        uint16 `json:"RemotePort"`
	State             string `json:"State"`
	Protocol          string `json:"Protocol"`
	OwningProcess     uint32 `json:"OwningProcess"`
	OwningProcessName string `json:"OwningProcessName"`
}

type netDiff struct {
	hostIP string
	seen   map[NetEvent]bool
	primed bool
}

// New filters unspecified addresses and the agent's own traffic to the host
// (that is the capture channel, not sample behaviour) and returns new rows.
func (d *netDiff) New(cur []Conn, procs []Proc) []NetEvent {
	names := make(map[uint32]string, len(procs))
	for _, p := range procs {
		names[p.PID] = baseName(p.Name)
	}
	host, _ := netip.ParseAddr(d.hostIP)
	next := map[NetEvent]bool{}
	var rows []NetEvent
	for _, c := range cur {
		if c.LocalAddr.IsUnspecified() || c.RemoteAddr.IsUnspecified() || c.RemoteAddr.Unmap() == host {
			continue
		}
		name := names[c.PID]
		if name == "" {
			name = "Unknown"
		}
		ev := NetEvent{c.LocalAddr.String(), c.LocalPort, c.RemoteAddr.String(), c.RemotePort, c.State, "TCP", c.PID, name}
		next[ev] = true
		rows = append(rows, ev)
	}
	prev, primed := d.seen, d.primed
	d.seen, d.primed = next, true
	if !primed {
		return nil
	}
	var out []NetEvent
	for _, ev := range rows {
		if !prev[ev] {
			out = append(out, ev)
		}
	}
	return out
}
