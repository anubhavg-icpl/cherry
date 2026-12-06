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
// (VirtualQueryEx + ReadProcessMemory), memdump_linux.go reads
// /proc/<pid>/maps + /proc/<pid>/mem (its region plan is the portable
// memdump_maps.go), and memdump_other.go is a stub. Linux has the same
// contract, caps and schedule; only the crash trigger is Windows-only (there
// is no WER on Linux: a Linux crash is caught only by the early dumps).
//
// Invariants:
//   - Only autorun sessions dump (the agent knows when and what it started).
//     Targets are processes that did not exist at the baseline taken just
//     before the sample started: the sample's tree (roots = the started file,
//     anything run from the extraction folder, or a process whose command line
//     names the sample; plus their descendants by parent PID, whatever their
//     image, because .NET RATs hollow RegAsm.exe / MSBuild.exe / AppLaunch.exe)
//     and any other new process whose image is outside the OS's dirs
//     (memdumpSystemDirs: %SystemRoot% and Program Files on Windows; /usr,
//     /lib*, /bin, /sbin, /snap on Linux). Never the agent itself, nor the
//     system-image launchers it spawns to start the sample (cmd /c start,
//     explorer "<path>", /bin/sh <script>).
//   - Each dump is at most dropMax (32 MiB) bytes; the host enforces the same.
//     A session dumps at most memdumpMaxProcs distinct processes and
//     memdumpMaxBytes bytes in all (the host's drop quota is 512 MiB).
//   - Each process is dumped at most once per round; a dump whose SHA-256 was
//     already sent this session is neither uploaded nor reported again.
//   - The process cap counts PROCESSES (PIDs), not dumps: every round of the
//     same PID (early, crash, timed, end) shares the one slot it took, and
//     only a dump that read memory takes a slot (d.procs, set in dumpOnce).
//   - When dumps happen, three ways (see "event-driven dumps" below):
//     timed rounds of all targets (defaultMemdumpAt); early dumps of each
//     target shortly after it first shows in the process stream
//     (defaultMemdumpEarly); and a crash dump the moment a WerFault.exe names
//     a target's PID. A process that exits cleanly before its first early
//     dump is still missed: CAPE hooks NtTerminateProcess for that, the
//     agent hooks nothing.
//   - Dumps never run on a collector goroutine: the collectors only hand
//     their observations to one bounded channel (observe, non-blocking) and
//     one worker per session dumps, one process at a time.
//
// WIRE CONTRACT with the host (a parallel host change reads these names):
// POST /api/drop with X-Cherry-Path "memory:<pid>:<image base name>" and the
// dump bytes, then POST /api/post/memdump with exactly
//
//	{"Process":"asyncrat.exe","PID":5472,"Path":"C:\\...\\asyncrat.exe",
//	 "SHA256":"<lowercase hex of the dump bytes>","Size":123456,"Regions":17,"Reason":"exit"}
//
// Reason is "interval" (a timed round, or an early dump, after the start),
// "end" (the agent is stopping while the session still runs) or "exit" (the
// process is crashing: WER is reporting it, see crashedPID). The host
// whitelists exactly these three (analysis/samplefile.go dumpReasons) and
// shows any other value as "unknown", which is why early dumps reuse
// "interval" instead of a reason of their own.
// TestMemdumpEventIsTheHostContract guards the names.
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

// defaultMemdumpEarly: each target is dumped again this long after the
// memdumper first sees it (memdumper.watch), because the timed rounds are
// too late for samples that die young. Lab evidence (Windows Server 2025,
// real samples): Snake Keylogger (Themida) started at t=2 s and crashed at
// t=16 s, AsyncRAT crashed at about t=10 s; both got 0 dumps from the 30 s
// round. The first sighting is itself ~1 s (ETW buffers) to 2 s (the
// SniffEvery poll) after the real start, so:
//   - 3 s: a protector's or loader's first stage (Themida, .NET crypters)
//     has usually unpacked by ~4-5 s after the start; much earlier and the
//     dump is mostly the still-packed stub.
//   - 8 s: lands ~9-10 s after the start, inside the shortest lifetime seen
//     (AsyncRAT, ~10 s); 10 s would land after it.
//
// A crash is caught anyway by the WerFault trigger; these two cover a
// process that dies without WER (ExitProcess, TerminateProcess, a killed
// tree) and give YARA an unpacked view long before the 30 s round.
var defaultMemdumpEarly = []time.Duration{3 * time.Second, 8 * time.Second}

// memdumpKnownMax bounds the processes the session's worker remembers (a
// fork bomb must not grow it without end); past it, new PIDs are ignored
// by the event-driven dumps and left to the timed rounds.
const memdumpKnownMax = 1 << 14

// memdumpObsQueue bounds the observations waiting for the worker. A full
// queue drops: the next poll carries the whole process table again.
const memdumpObsQueue = 64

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
	SystemDirs []string // the OS's dirs (memdumpSystemDirs): their images are targets only in the sample tree
	// Hidden reports the agent's own helper processes (human.go's
	// `cherry-agent human`): excluded exactly like Self. nil = none.
	Hidden func(pid uint32) bool
}

// underDir reports whether path is dir or inside it. The OS is told by dir:
// a dir starting with '/' is a Linux path, compared exactly (Linux names
// are case-sensitive: /usr is not /USR, and a sample may live in /home/a/Usr);
// any other dir is Windows-style, case-insensitive, either separator.
func underDir(path, dir string) bool {
	if path == "" || dir == "" {
		return false
	}
	norm := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, `\`, "/")) }
	if strings.HasPrefix(dir, "/") {
		norm = func(s string) string { return s }
	}
	p, d := norm(path), strings.TrimRight(norm(dir), "/")
	return p == d || strings.HasPrefix(p, d+"/")
}

// cmdlineNames reports whether a command line mentions path (a launcher
// such as `cmd /c start "" <sample>` or `/bin/sh <sample>`); case-folded
// only for Windows paths, like underDir.
func cmdlineNames(cmdline, path string) bool {
	if path == "" {
		return false
	}
	if strings.HasPrefix(path, "/") {
		return strings.Contains(cmdline, path)
	}
	return strings.Contains(strings.ToLower(cmdline), strings.ToLower(path))
}

// samePath compares two image paths the way underDir compares dirs.
func samePath(a, b string) bool {
	if strings.HasPrefix(a, "/") || strings.HasPrefix(b, "/") {
		return a == b
	}
	return strings.EqualFold(a, b)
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
		if p.PID == 0 || p.PID == r.Self || (r.Hidden != nil && r.Hidden(p.PID)) {
			continue
		}
		fresh = append(fresh, p)
	}
	isRoot := func(p Proc) bool {
		// trimDeleted: a Linux sample that unlinked its own file (Mirai
		// does at once) reads as "<path> (deleted)" (procfs.go).
		if r.Sample != "" && (samePath(trimDeleted(p.Path), r.Sample) || cmdlineNames(p.Cmdline, r.Sample)) {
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
		// WerFault.exe -u -p <sample> is the crashing sample's child, so it is
		// in the tree; its memory is Windows' reporter, never the sample's.
		if !launcher(p) && !isWER(p) {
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
		if !visited[p.PID] && p.Path != "" && !underAny(p.Path, r.SystemDirs) && !isWER(p) {
			out = append(out, p)
		}
	}
	return out
}

// === crash detection ===

// isWER reports whether p is Windows Error Reporting's reporter: WerFault.exe,
// or WerFaultSecure.exe for protected processes. sameImage, because an ETW
// name is cut to 14 characters.
func isWER(p Proc) bool {
	n := imageBase(p)
	return sameImage(n, "WerFault.exe") || sameImage(n, "WerFaultSecure.exe")
}

// crashedPID returns the PID a WerFault.exe command line reports on, from
// its "-p <pid>" switch. Two forms were seen for one crash on a lab run
// (Windows Server 2025; 4636 = the crashing sample):
//
//	WerFault.exe -u -p 4636 -s 2612              (child of the sample)
//	WerFault.exe -pss -s 388 -p 4636 -ip 4636    (child of svchost, WerSvc)
//
// Only the exact token "-p" (or "/p") counts: "-pss" and "-ip" are other
// switches. Tokens are split on white space; a quoted image path with
// spaces only adds tokens before the switches.
func crashedPID(cmdline string) (uint32, bool) {
	f := strings.Fields(cmdline)
	for i := 0; i+1 < len(f); i++ {
		if !strings.EqualFold(f[i], "-p") && !strings.EqualFold(f[i], "/p") {
			continue
		}
		n, err := strconv.ParseUint(strings.Trim(f[i+1], `"`), 10, 32)
		if err != nil || n == 0 {
			return 0, false
		}
		return uint32(n), true
	}
	return 0, false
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
	dir      string          // temp files; removed after each upload
	early    []time.Duration // per-process offsets from its first sighting
	obs      chan []Proc     // collectors -> watch; see observe

	// mu is held for ONE process's dump at a time, not a whole round, so
	// a crash dump from watch can run between two processes of a timed
	// round instead of waiting out up to 16 dumps.
	mu     sync.Mutex
	procs  map[uint32]bool // PIDs holding a slot of memdumpMaxProcs
	rounds map[string]bool // "<round>/<pid>": dumped this round already
	sent   map[string]bool // SHA-256 of every dump sent this session
	bytes  int64
}

// memdumpTap hands the collectors' process observations to the session's
// memdumper, which exists only after the sample started (the collectors
// start first, to take their baselines). A nil tap or an unset memdumper
// takes nothing.
type memdumpTap struct{ d atomic.Pointer[memdumper] }

func (t *memdumpTap) see(ps ...Proc) {
	if t == nil {
		return
	}
	if d := t.d.Load(); d != nil {
		d.observe(ps)
	}
}

// observe queues one observation for watch without ever blocking the
// collector that made it: a full queue drops it.
func (d *memdumper) observe(ps []Proc) {
	if len(ps) == 0 {
		return
	}
	select {
	case d.obs <- ps:
	default:
	}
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
	procs, err := d.a.cfg.Sources.Procs.Processes()
	if err != nil {
		d.a.cfg.Logf("memdump: %v", err)
		return
	}
	for _, p := range chooseTargets(d.baseline, procs, d.rule) {
		if ctx.Err() != nil {
			return
		}
		d.dumpOnce(ctx, p, round, reason)
	}
}

// dumpOnce dumps p once for round within the session's caps. The process
// cap is per PID (d.procs), so a PID dumped early, at its crash and in the
// timed rounds holds ONE slot; only a dump that read memory takes a slot:
// one that exited or is protected must not crowd out the rest.
func (d *memdumper) dumpOnce(ctx context.Context, p Proc, round, reason string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := fmt.Sprintf("%s/%d", round, p.PID)
	if ctx.Err() != nil || d.bytes >= memdumpMaxBytes || d.rounds[key] ||
		(!d.procs[p.PID] && len(d.procs) >= memdumpMaxProcs) {
		return
	}
	d.rounds[key] = true
	if d.one(ctx, p, reason, min(int64(dropMax), memdumpMaxBytes-d.bytes)) {
		d.procs[p.PID] = true
	}
}

// === event-driven dumps ===

// earlyDue is one pending early dump: round i of process p, due at at.
type earlyDue struct {
	at time.Time
	p  Proc
	i  int
}

// watch is the session's one dump worker for event-driven dumps; it runs
// until ctx ends. It folds every observation into known (each process seen
// since the start, alive or gone: a gone parent still links its children
// to the sample's tree), recomputes the targets with chooseTargets, then
//   - crash: a WerFault.exe whose "-p" names a target dumps that target at
//     once, reason "exit". This works because WER keeps the faulting
//     process alive, suspended, while it collects its report (seconds), so
//     its memory is still there to read; once WER is done the process is
//     gone. Once per PID: one crash starts two WerFaults (-u and -pss).
//   - early: each new target is queued for dumps at d.early after its first
//     sighting, reason "interval" (see defaultMemdumpEarly).
//
// Dumps run here, one at a time, never on a collector's goroutine.
func (d *memdumper) watch(ctx context.Context) {
	known := map[uint32]Proc{}
	scheduled := map[uint32]bool{} // early dumps queued
	crashed := map[uint32]bool{}   // crash dump done
	var queue []earlyDue           // sorted by at
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ps := <-d.obs:
			now := time.Now()
			for _, p := range ps {
				old, ok := known[p.PID]
				switch {
				case ok && sameImage(old.Name, p.Name):
					// A poll of a process that is exiting reads neither path
					// nor command line: keep what an earlier sighting had.
					if p.Path == "" {
						p.Path = old.Path
					}
					if p.Cmdline == "" {
						p.Cmdline = old.Cmdline
					}
				case ok: // PID reused by a new image: a new process
					delete(scheduled, p.PID)
					delete(crashed, p.PID)
				case len(known) >= memdumpKnownMax:
					continue
				}
				known[p.PID] = p
			}
			all := make([]Proc, 0, len(known))
			for _, p := range known {
				all = append(all, p)
			}
			targets := map[uint32]Proc{}
			for _, t := range chooseTargets(d.baseline, all, d.rule) {
				targets[t.PID] = t
			}
			// Crashes first: the faulting process lives only while WER reports.
			for _, p := range ps {
				if !isWER(p) {
					continue
				}
				pid, ok := crashedPID(p.Cmdline)
				if t, isTarget := targets[pid]; ok && isTarget && !crashed[pid] {
					crashed[pid] = true
					d.dumpOnce(ctx, t, reasonExit, reasonExit)
				}
			}
			for pid, t := range targets {
				if scheduled[pid] {
					continue
				}
				scheduled[pid] = true
				for i, off := range d.early {
					queue = append(queue, earlyDue{at: now.Add(off), p: t, i: i})
				}
			}
			sort.SliceStable(queue, func(i, j int) bool { return queue[i].at.Before(queue[j].at) })
		case <-timer.C:
		}
		for len(queue) > 0 && !time.Now().Before(queue[0].at) && ctx.Err() == nil {
			e := queue[0]
			queue = queue[1:]
			p := known[e.p.PID]
			if !sameImage(p.Name, e.p.Name) {
				continue // the PID now belongs to another image
			}
			e.p = p // the freshest path, for the dump's image filter
			d.dumpOnce(ctx, e.p, fmt.Sprintf("early-%d", e.i), reasonInterval)
		}
		timer.Stop()
		if len(queue) > 0 {
			timer.Reset(time.Until(queue[0].at))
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
// started, and the event-driven worker (watch) fed through tap by the
// collectors; baseline is the process table read just before. It returns
// the session's dumper (for the "end" round), or nil where dumps are
// unsupported.
func (a *Agent) startMemdumps(ctx context.Context, wg *sync.WaitGroup, tap *memdumpTap, baseline []Proc, sample string) *memdumper {
	dump := a.cfg.DumpMemory
	if dump == nil {
		if !memdumpSupported {
			return nil
		}
		dump = osDumpMemory
	}
	dir := a.cfg.DumpDir
	if dir == "" {
		var err error
		// Outside every watched file root (FileRoots), so the file scanner
		// never reports the agent's own dumps: see memdumpDir per OS.
		if dir, err = memdumpDir(); err != nil {
			a.cfg.Logf("memdump: %v", err)
			return nil
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		a.cfg.Logf("memdump: %v", err)
		return nil
	}
	base := make(map[uint32]string, len(baseline))
	for _, p := range baseline {
		base[p.PID] = p.Name
	}
	early := a.cfg.MemdumpEarly
	if early == nil {
		early = defaultMemdumpEarly
	}
	d := &memdumper{a: a, dump: dump, dir: dir, baseline: base, early: early,
		obs:   make(chan []Proc, memdumpObsQueue),
		rule:  targetRule{Self: uint32(os.Getpid()), Hidden: a.hidden.has, Sample: sample, Dest: a.cfg.Dest, SystemDirs: memdumpSystemDirs()},
		procs: map[uint32]bool{}, rounds: map[string]bool{}, sent: map[string]bool{}}
	at := a.cfg.MemdumpAt
	if at == nil {
		at = defaultMemdumpAt
	}
	start := time.Now()
	wg.Add(2)
	go func() {
		defer wg.Done()
		d.watch(ctx)
	}()
	tap.d.Store(d)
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
