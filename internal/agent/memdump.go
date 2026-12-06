// memdump.go: process memory dumps of the sample's processes, for the host's
// YARA (CAPE-style "procdump", written from the Win32 docs; no CAPE code:
// CAPEv2 is GPL-3.0, Cherry is MIT OR Apache-2.0).
//
// Why: most real samples are packed, so YARA family rules miss the file on
// disk and match only the unpacked payload in memory (seen on a lab run: 2 of
// 12 packed Windows samples matched statically). The agent therefore reads
// the sample's processes' memory a while after starting it and uploads the
// bytes as a drop the host scans like any other.
//
// This file is the portable half (selection, ordering, capping, the session
// scheduler), tested on any OS; memdump_windows.go reads memory
// (VirtualQueryEx + ReadProcessMemory) and memdump_other.go is a stub.
//
// Invariants:
//   - Only autorun sessions dump (the agent knows when and what it started).
//     Targets are processes that did not exist at the baseline taken just
//     before the sample started: the sample's tree (roots = the started file,
//     anything run from the extraction folder, or a process whose command line
//     names the sample; plus their descendants by parent PID, whatever their
//     image, because .NET RATs hollow RegAsm.exe / MSBuild.exe / AppLaunch.exe)
//     and any other new process whose image is outside %SystemRoot% and
//     Program Files. Never the agent itself, nor the system-image launchers it
//     spawns to start the sample (cmd /c start, explorer "<path>").
//   - Each dump is at most dropMax (32 MiB) bytes; the host enforces the same.
//     A session dumps at most memdumpMaxProcs distinct processes and
//     memdumpMaxBytes bytes in all (the host's drop quota is 512 MiB).
//   - Each process is dumped at most once per round; a dump whose SHA-256 was
//     already sent this session is neither uploaded nor reported again.
//   - A process that has exited cannot be dumped. CAPE hooks NtTerminateProcess
//     to dump at exit; the agent hooks nothing, so a sample that unpacks, runs
//     and exits between two rounds is missed. "exit" is part of the event
//     contract for a future hook and never sent today.
//
// WIRE CONTRACT with the host (a parallel host change reads these names):
// POST /api/drop with X-Cherry-Path "memory:<pid>:<image base name>" and the
// dump bytes, then POST /api/post/memdump with exactly
//
//	{"Process":"asyncrat.exe","PID":5472,"Path":"C:\\...\\asyncrat.exe",
//	 "SHA256":"<lowercase hex of the dump bytes>","Size":123456,"Regions":17,"Reason":"exit"}
//
// Reason is "interval" (a timed round after the start), "end" (the agent is
// stopping while the session still runs) or "exit" (see above).
// TestMemdumpEventIsTheHostContract guards the names.
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	memdumpMaxProcs = 16        // distinct processes dumped per session
	memdumpMaxBytes = 256 << 20 // all dumps of a session together; half the host's drop quota
	memdumpEndWait  = 20 * time.Second
)

// defaultMemdumpAt: early enough to catch a sample that unpacks and idles,
// late enough for the slower .NET loaders to have unpacked.
var defaultMemdumpAt = []time.Duration{30 * time.Second, 120 * time.Second}

const (
	reasonExit     = "exit"
	reasonInterval = "interval"
	reasonEnd      = "end"
)

// MemdumpEvent is the "memdump" payload; see the wire contract above.
type MemdumpEvent struct {
	Process string `json:"Process"`
	PID     uint32 `json:"PID"`
	Path    string `json:"Path"`
	SHA256  string `json:"SHA256"`
	Size    int64  `json:"Size"`
	Regions int    `json:"Regions"`
	Reason  string `json:"Reason"`
}

// DUMP FORMAT, on purpose: the selected regions' bytes concatenated, no
// header, no addresses, no PE rebuild. YARA matches raw bytes, which is all
// the host does with a dump; a minidump or a per-region container would
// need a parser on the host for no gain in matches, and a rebuilt PE
// (CAPE's) needs import fixing that is out of scope. Do not "improve" it
// into a structured format without changing the host's scanner with it.
// Patterns that straddle two regions can match falsely or not at all; that
// is the accepted cost.
//
// MemDumper writes the planned regions (planRegions) of process pid, whose
// image is image, to w: at most max bytes. It returns how many regions it
// wrote bytes of. Config.DumpMemory; nil = this OS's osDumpMemory.
type MemDumper func(pid uint32, image string, w io.Writer, max int64) (regions int, err error)

// === process selection ===

// targetRule is what chooseTargets needs to know about this guest and run.
type targetRule struct {
	Self       uint32   // the agent's PID
	Sample     string   // the file the agent started
	Dest       string   // the folder samples are extracted into
	SystemDirs []string // %SystemRoot%, Program Files: their images are targets only in the sample tree
}

// underDir reports whether path is dir or inside it, Windows-style
// (case-insensitive, either separator), and also for '/' paths.
func underDir(path, dir string) bool {
	if path == "" || dir == "" {
		return false
	}
	norm := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, `\`, "/")) }
	p, d := norm(path), strings.TrimRight(norm(dir), "/")
	return p == d || strings.HasPrefix(p, d+"/")
}

func underAny(path string, dirs []string) bool {
	for _, d := range dirs {
		if underDir(path, d) {
			return true
		}
	}
	return false
}

// chooseTargets returns the processes of cur worth dumping, the sample tree
// first (breadth-first from its roots), then other new non-system processes
// in snapshot order. baseline maps the PIDs alive before the sample started
// to their image names: a PID in it with the same image is not new.
func chooseTargets(baseline map[uint32]string, cur []Proc, r targetRule) []Proc {
	var fresh []Proc
	for _, p := range cur {
		if name, ok := baseline[p.PID]; ok && sameImage(name, p.Name) {
			continue
		}
		if p.PID == 0 || p.PID == r.Self {
			continue
		}
		fresh = append(fresh, p)
	}
	isRoot := func(p Proc) bool {
		if r.Sample != "" && (strings.EqualFold(p.Path, r.Sample) ||
			strings.Contains(strings.ToLower(p.Cmdline), strings.ToLower(r.Sample))) {
			return true
		}
		return underDir(p.Path, r.Dest)
	}
	// The agent's own launchers (cmd /c start, explorer "<path>") name the
	// sample on their command line: they are roots, so the tree below them
	// counts, but not targets themselves.
	launcher := func(p Proc) bool { return p.PPID == r.Self && underAny(p.Path, r.SystemDirs) }

	kids := map[uint32][]Proc{}
	for _, p := range fresh {
		if p.PPID != p.PID {
			kids[p.PPID] = append(kids[p.PPID], p)
		}
	}
	// visited guards against PID-reuse cycles, as in buildTree.
	visited := map[uint32]bool{}
	var out, queue []Proc
	for _, p := range fresh {
		if isRoot(p) && !visited[p.PID] {
			visited[p.PID] = true
			queue = append(queue, p)
		}
	}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		if !launcher(p) {
			out = append(out, p)
		}
		for _, c := range kids[p.PID] {
			if !visited[c.PID] {
				visited[c.PID] = true
				queue = append(queue, c)
			}
		}
	}
	for _, p := range fresh {
		// An empty path is a process the agent may not open: nothing to read.
		if !visited[p.PID] && p.Path != "" && !underAny(p.Path, r.SystemDirs) {
			out = append(out, p)
		}
	}
	return out
}

// === region selection ===

// Win32 VirtualQueryEx values (MEMORY_BASIC_INFORMATION, "Memory Protection
// Constants"); kept here so the plan is testable off Windows.
const (
	memCommit  = 0x1000
	memPrivate = 0x20000
	memMapped  = 0x40000
	memImage   = 0x1000000

	pageNoAccess         = 0x01
	pageReadOnly         = 0x02
	pageReadWrite        = 0x04
	pageWriteCopy        = 0x08
	pageExecute          = 0x10
	pageExecuteRead      = 0x20
	pageExecuteReadWrite = 0x40
	pageExecuteWriteCopy = 0x80
	pageGuard            = 0x100
)

// memRegion is one VirtualQueryEx answer. File is the DOS path of the image
// backing a MEM_IMAGE region, "" when unknown.
type memRegion struct {
	Base, Size           uint64
	State, Protect, Type uint32
	File                 string
}

func (m memRegion) tier() int {
	switch m.Protect & 0xff {
	case pageExecuteRead, pageExecuteReadWrite, pageExecuteWriteCopy:
		return 0 // code: unpacked payloads and shellcode
	case pageReadWrite, pageWriteCopy:
		if m.Type == memPrivate {
			return 1 // heaps: decrypted configs and strings
		}
	}
	return 2 // the rest readable: the sample's own .rdata/.data, private read-only
}

func (m memRegion) readable() bool {
	if m.Protect&pageGuard != 0 {
		return false
	}
	switch m.Protect & 0xff {
	case pageReadOnly, pageReadWrite, pageWriteCopy, pageExecuteRead, pageExecuteReadWrite, pageExecuteWriteCopy:
		return true
	}
	return false // PAGE_NOACCESS, PAGE_EXECUTE (execute-only: ReadProcessMemory fails)
}

// planRegions picks and orders the regions to dump, at most max bytes in
// all (the last region is cut to fit): committed, readable, private or
// image memory; executable first, then private writable, then the rest,
// each by address. Image regions of modules under systemRoot are left out
// (ntdll, kernel32, the CLR: identical on every guest, and the cap would
// fill with them) EXCEPT the process's own image: a hollowed RegAsm.exe
// lives in %SystemRoot%\Microsoft.NET and its image region is where an
// in-place hollowing writes the payload.
func planRegions(regions []memRegion, systemRoot, mainImage string, max int64) []memRegion {
	var pick []memRegion
	for _, m := range regions {
		if m.State != memCommit || m.Size == 0 || !m.readable() {
			continue
		}
		if m.Type != memPrivate && m.Type != memImage {
			continue // MEM_MAPPED: file views and shared sections, not the process's own code
		}
		if m.Type == memImage && underDir(m.File, systemRoot) && !strings.EqualFold(m.File, mainImage) {
			continue
		}
		pick = append(pick, m)
	}
	sort.SliceStable(pick, func(i, j int) bool {
		if ti, tj := pick[i].tier(), pick[j].tier(); ti != tj {
			return ti < tj
		}
		return pick[i].Base < pick[j].Base
	})
	var out []memRegion
	left := uint64(max)
	for _, m := range pick {
		if left == 0 {
			break
		}
		if m.Size > left {
			m.Size = left
		}
		left -= m.Size
		out = append(out, m)
	}
	return out
}

// === session scheduler ===

// memdumper is one session's dumping state.
type memdumper struct {
	a        *Agent
	dump     MemDumper
	rule     targetRule
	baseline map[uint32]string
	dir      string // temp files; removed after each upload

	mu     sync.Mutex // rounds run one at a time; "end" may overlap a timed round
	procs  map[uint32]bool
	rounds map[string]bool // "<round>/<pid>": dumped this round already
	sent   map[string]bool // SHA-256 of every dump sent this session
	bytes  int64
}

// imageBase is the image's file name, either separator.
func imageBase(p Proc) string {
	n := p.Name
	if p.Path != "" {
		n = p.Path[strings.LastIndexAny(p.Path, `\/`)+1:]
	}
	return n
}

// round dumps every target once for round (a name unique per round, e.g.
// "interval-1") and reports each new dump with reason.
func (d *memdumper) round(ctx context.Context, round, reason string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	procs, err := d.a.cfg.Sources.Procs.Processes()
	if err != nil {
		d.a.cfg.Logf("memdump: %v", err)
		return
	}
	for _, p := range chooseTargets(d.baseline, procs, d.rule) {
		if ctx.Err() != nil || d.bytes >= memdumpMaxBytes {
			return
		}
		key := fmt.Sprintf("%s/%d", round, p.PID)
		if d.rounds[key] || (!d.procs[p.PID] && len(d.procs) >= memdumpMaxProcs) {
			continue
		}
		d.rounds[key] = true
		// Only a process with readable memory takes one of the session's
		// slots: one that exited or is protected must not crowd out the rest.
		if d.one(ctx, p, reason, min(int64(dropMax), memdumpMaxBytes-d.bytes)) {
			d.procs[p.PID] = true
		}
	}
}

// one dumps p and sends the dump unless already sent; true = p had
// readable memory.
func (d *memdumper) one(ctx context.Context, p Proc, reason string, max int64) bool {
	f, err := os.CreateTemp(d.dir, "memdump-*.bin")
	if err != nil {
		d.a.cfg.Logf("memdump: %v", err)
		return false
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	cw := &countWriter{w: io.MultiWriter(f, h)}
	n, err := d.dump(p.PID, p.Path, cw, max)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil || cw.n == 0 {
		d.a.cfg.Logf("memdump %d %s: %d bytes, %v", p.PID, p.Name, cw.n, err) // exited, protected, or nothing readable
		return false
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if d.sent[sum] {
		return true // unchanged since an earlier round
	}
	d.sent[sum] = true
	d.bytes += cw.n
	name := imageBase(p)
	d.a.uploadAs(ctx, f.Name(), fmt.Sprintf("memory:%d:%s", p.PID, name))
	d.a.post(ctx, "memdump", MemdumpEvent{Process: name, PID: p.PID, Path: p.Path, SHA256: sum,
		Size: cw.n, Regions: n, Reason: reason})
	return true
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n += int64(n)
	return n, err
}

// startMemdumps runs the timed rounds after the sample at sample was
// started; baseline is the process table read just before. It returns the
// session's dumper (for the "end" round), or nil where dumps are
// unsupported.
func (a *Agent) startMemdumps(ctx context.Context, wg *sync.WaitGroup, baseline []Proc, sample string) *memdumper {
	dump := a.cfg.DumpMemory
	if dump == nil {
		if !memdumpSupported {
			return nil
		}
		dump = osDumpMemory
	}
	dir := a.cfg.DumpDir
	if dir == "" {
		exe, err := os.Executable()
		if err != nil {
			a.cfg.Logf("memdump: %v", err)
			return nil
		}
		// Beside the agent (%ProgramFiles%\Cherry), outside every watched
		// file root, so the file scanner never reports the agent's own dumps.
		dir = filepath.Join(filepath.Dir(exe), "memdumps")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		a.cfg.Logf("memdump: %v", err)
		return nil
	}
	base := make(map[uint32]string, len(baseline))
	for _, p := range baseline {
		base[p.PID] = p.Name
	}
	d := &memdumper{a: a, dump: dump, dir: dir, baseline: base,
		rule:  targetRule{Self: uint32(os.Getpid()), Sample: sample, Dest: a.cfg.Dest, SystemDirs: memdumpSystemDirs()},
		procs: map[uint32]bool{}, rounds: map[string]bool{}, sent: map[string]bool{}}
	at := a.cfg.MemdumpAt
	if at == nil {
		at = defaultMemdumpAt
	}
	start := time.Now()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i, off := range at {
			sleep(ctx, time.Until(start.Add(off)))
			if ctx.Err() != nil {
				return
			}
			d.round(ctx, fmt.Sprintf("%s-%d", reasonInterval, i), reasonInterval)
		}
	}()
	return d
}
