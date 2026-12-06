// lineage.go: fork-only children and renames of the sample's processes,
// from the Linux process connector (execwatch.go), portable so it is
// tested against a fixture /proc on any OS.
//
// Why: an exec event is the only process event the agent reported, and
// the poller (every 2 s) names a process by its executable. Mirai-style
// bots do neither thing it could see: they fork() WITHOUT exec to
// daemonize (the parent exits at once, the child carries on), rename
// themselves (prctl(PR_SET_NAME) or a write to /proc/self/comm, and an
// argv overwrite), and fork workers (killer, scanner). A real Mirai run
// on an Ubuntu 24.04 guest showed only the started process and one
// connection. So, for processes of the sample's tree only (sampleTree):
//   - a child forked by one that has not exec'd forkExecGrace later is
//     reported as a process with Note noteForked, named by its comm (what
//     the sample chose), parent = the forking process (it may have exited:
//     its name is read at fork time);
//   - a PROC_EVENT_COMM of a thread-group leader is reported as a "proc"
//     event with Note noteRenamed: the same PID under its new name. It is
//     not a new process: it bypasses procDiff.Saw and the memdumper.
//
// Bounds (the sample controls the event rate): at most lineagePendingMax
// forks wait for their grace; renames are at most renamesPerProc per PID
// and renameBurst at once, refilled one per renameEvery; the tree holds at
// most sampleTreeMax PIDs. Past a bound, events are dropped: the poller
// still sees every survivor (by image name, without a Note).
//
// Scope, on purpose: only the sample tree. Browsers (Chrome's zygote,
// Firefox's fork server) and shells fork without exec all the time; a
// guest-wide rule would flood the feed exactly as the kworker renames did
// (procfs.go GUARD).
package agent

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// procKind tells the exec watcher's records apart (Proc.kind).
type procKind uint8

const (
	kindExec    procKind = iota // a new process: an exec, or a poll
	kindForked                  // a fork-only child of the sample tree
	kindRenamed                 // a sample-tree process changed its comm: NOT a new process
)

const (
	noteForked     = "forked without exec (a copy of its parent: daemonizing or a worker); the name is the comm it runs under"
	noteForkedGone = "forked without exec and exited before it could be read: the name shown is its parent's"
)

func noteRenamed(comm string) string {
	return "renamed itself to " + strconv.Quote(comm) + " (comm, e.g. prctl PR_SET_NAME); the path is its executable"
}

const (
	// forkExecGrace: a fork-and-exec (a shell running a command) execs
	// within microseconds to a few milliseconds; a fork still not exec'd
	// after this is a fork-only child. Also the time a daemonizing child
	// gets to rename itself before it is read, so the report carries the
	// new name instead of a separate rename record.
	forkExecGrace     = 200 * time.Millisecond
	lineagePendingMax = 1024
	renamesPerProc    = 4
	renameBurst       = 20
	renameEvery       = 100 * time.Millisecond
	sampleTreeMax     = 1 << 14
)

// procTracker is the sample tree as the watcher asks it (sampleTree).
type procTracker interface {
	// forked records child as in the tree when parent is, and reports
	// whether it is; a child of anything else is dropped from the tree (its
	// PID was reused).
	forked(child, parent uint32) bool
	has(pid uint32) bool
}

// lineageSource is an ExecSource that also reports fork-only children and
// renames of t's processes through fn, as kindForked / kindRenamed records.
type lineageSource interface {
	watchLineage(ctx context.Context, t procTracker, fn func(p, parent Proc)) error
}

// === sample tree ===

// sampleTree is the set of PIDs of the sample's processes: those running
// from dest (the extraction folder, " (deleted)" included: underDir is a
// prefix test) or naming a file in it on their command line (`/bin/sh
// <script>`), and their descendants. Shared by the watcher and the poller.
type sampleTree struct {
	mu   sync.Mutex
	dest string
	pids map[uint32]bool
}

func newSampleTree(dest string) *sampleTree {
	return &sampleTree{dest: dest, pids: map[uint32]bool{}}
}

// observe adds each process that is a root or a child of the tree.
func (t *sampleTree) observe(ps ...Proc) {
	if t.dest == "" {
		return
	}
	// The trailing separator: /home/a/Desktop/temporary is not the folder.
	// By the path's style, like underDir, not the agent's OS.
	inDest := t.dest + `\`
	if strings.HasPrefix(t.dest, "/") {
		inDest = t.dest + "/"
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range ps {
		if t.pids[p.PID] || len(t.pids) >= sampleTreeMax {
			continue
		}
		if underDir(p.Path, t.dest) || cmdlineNames(p.Cmdline, inDest) || t.pids[p.PPID] && p.PPID != 0 {
			t.pids[p.PID] = true
		}
	}
}

func (t *sampleTree) forked(child, parent uint32) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.pids[parent] {
		delete(t.pids, child)
		return false
	}
	if len(t.pids) < sampleTreeMax {
		t.pids[child] = true
	}
	return true
}

func (t *sampleTree) has(pid uint32) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pids[pid]
}

// === lineage: the watcher's state ===

// lineage is owned by the watcher's one goroutine: no lock.
type lineage struct {
	root    string // the proc root
	t       procTracker
	pending map[uint32]pendingFork
	queue   []forkDue // in fork order = due order (one grace for all)
	renamed map[uint32]int
	tokens  int
	refill  time.Time
	cmdBuf  []byte
}

type pendingFork struct {
	parent                 uint32
	parentName, parentPath string // read at fork time: the parent may exit at once
	at                     time.Time
}

type forkDue struct {
	pid uint32
	at  time.Time
}

func newLineage(root string, t procTracker) *lineage {
	return &lineage{root: root, t: t, pending: map[uint32]pendingFork{}, renamed: map[uint32]int{}, cmdBuf: make([]byte, maxCmdline)}
}

// fork handles every new process of the guest (the connector's FORK).
func (l *lineage) fork(child, parent uint32, now time.Time) {
	delete(l.renamed, child) // a reused PID starts afresh
	if l.t == nil || !l.t.forked(child, parent) {
		return
	}
	if len(l.pending) >= lineagePendingMax || len(l.queue) >= 4*lineagePendingMax {
		return
	}
	pf := pendingFork{parent: parent, at: now}
	if exe, err := os.Readlink(filepath.Join(l.root, strconv.FormatUint(uint64(parent), 10), "exe")); err == nil {
		pf.parentPath, pf.parentName = exe, filepath.Base(trimDeleted(exe))
	} else {
		pf.parentName = readName(l.root, parent)
	}
	l.pending[child] = pf
	l.queue = append(l.queue, forkDue{child, now})
}

// exec: pid exec'd, so it is not fork-only; its exec record reports it.
func (l *lineage) exec(pid uint32) { delete(l.pending, pid) }

// rename turns a comm change of a tracked process into a kindRenamed record.
func (l *lineage) rename(pid uint32, comm string, now time.Time) (Proc, bool) {
	if l.t == nil || !l.t.has(pid) {
		return Proc{}, false
	}
	if _, ok := l.pending[pid]; ok {
		return Proc{}, false // its fork record, still to come, reads the new comm
	}
	if l.renamed[pid] >= renamesPerProc || !l.take(now) {
		return Proc{}, false
	}
	if len(l.renamed) >= sampleTreeMax {
		l.renamed = map[uint32]int{}
	}
	l.renamed[pid]++
	p, ok := readProc(l.root, pid)
	if !ok {
		p = Proc{PID: pid} // gone already: the rename itself is still the evidence
	}
	p.Name, p.Note, p.kind = comm, noteRenamed(comm), kindRenamed
	return p, true
}

// take is the renames' token bucket.
func (l *lineage) take(now time.Time) bool {
	if l.refill.IsZero() {
		l.tokens, l.refill = renameBurst, now
	}
	if n := int(now.Sub(l.refill) / renameEvery); n > 0 {
		l.tokens = min(renameBurst, l.tokens+n)
		l.refill = l.refill.Add(time.Duration(n) * renameEvery)
	}
	if l.tokens == 0 {
		return false
	}
	l.tokens--
	return true
}

// due returns the fork-only children whose grace has passed, each with its
// parent as known at fork time.
func (l *lineage) due(now time.Time) [][2]Proc {
	var out [][2]Proc
	for len(l.queue) > 0 && !now.Before(l.queue[0].at.Add(forkExecGrace)) {
		d := l.queue[0]
		l.queue = l.queue[1:]
		pf, ok := l.pending[d.pid]
		if !ok || !pf.at.Equal(d.at) {
			continue // it exec'd, or this is an older fork of a reused PID
		}
		delete(l.pending, d.pid)
		out = append(out, [2]Proc{l.forkedProc(d.pid, pf), {PID: pf.parent, Name: pf.parentName}})
	}
	if len(l.queue) == 0 {
		l.queue = nil // let a burst's backing array go
	}
	return out
}

// forkedProc reads a fork-only child. Its executable is its parent's (no
// exec), so Path falls back to the parent's when the child's link is gone.
func (l *lineage) forkedProc(pid uint32, pf pendingFork) Proc {
	dir := filepath.Join(l.root, strconv.FormatUint(uint64(pid), 10))
	p := Proc{PID: pid, PPID: pf.parent, Path: pf.parentPath, Note: noteForked, kind: kindForked}
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		p.Path = exe
	}
	p.Cmdline = readCmdlineInto(filepath.Join(dir, "cmdline"), l.cmdBuf)
	if comm, err := os.ReadFile(filepath.Join(dir, "comm")); err == nil {
		p.Name = strings.TrimSuffix(string(comm), "\n")
	}
	if p.Name == "" {
		p.Name, p.Note = pf.parentName, noteForkedGone
	}
	return p
}

// pollName is the name the poller gives p (readProc: the executable's base
// name, else comm). A fork record is named by comm, so procDiff and the
// memdumper match it to polls of the same PID by this instead.
func pollName(p Proc) string {
	if p.kind == kindForked && p.Path != "" {
		return filepath.Base(trimDeleted(p.Path))
	}
	return p.Name
}
