package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// cnCommMsg builds a PROC_EVENT_COMM message as the kernel sends it.
func cnCommMsg(pid, tgid uint32, comm string) []byte {
	le := binary.LittleEndian
	b := make([]byte, nlmsgHdrLen+cnMsgLen+procEventHdrLen+24)
	le.PutUint32(b[0:], uint32(len(b)))
	m := b[nlmsgHdrLen:]
	le.PutUint32(m[0:], cnIdxProc)
	le.PutUint32(m[4:], cnValProc)
	ev := m[cnMsgLen:]
	le.PutUint32(ev[0:], procEventComm)
	le.PutUint32(ev[procEventHdrLen:], pid)
	le.PutUint32(ev[procEventHdrLen+4:], tgid)
	copy(ev[procEventHdrLen+8:procEventHdrLen+24], comm) // NUL-padded; 16 bytes = no NUL at all
	return b
}

// A process renaming itself (prctl(PR_SET_NAME), as Mirai does) is a
// COMM record of its leader; a thread naming itself is not the process.
func TestParseProcEventsReadsLeaderRenamesOnly(t *testing.T) {
	var d []byte
	d = append(d, cnCommMsg(500, 500, "xkqjdhsaxkqjdhs")...)  // 15 bytes + NUL: the kernel's longest
	d = append(d, cnCommMsg(501, 500, "GC worker")...)        // a thread of 500
	d = append(d, cnCommMsg(600, 600, "0123456789abcdef")...) // no NUL: cut at 16
	d = append(d, cnProcMsg(cnIdxProc, procEventExec, 700, 700)...)
	want := []cnEvent{{rename: true, pid: 500, comm: "xkqjdhsaxkqjdhs"}, {rename: true, pid: 600, comm: "0123456789abcdef"}, {exec: true, pid: 700}}
	if got := parseProcEvents(d); !slices.Equal(got, want) {
		t.Fatalf("events = %+v", got)
	}
	if got := parseExecs(d); !slices.Equal(got, []uint32{700}) {
		t.Fatalf("a rename was read as an exec: %v", got)
	}
}

const tmpDest = "/home/ubuntu/Desktop/temp"

// miraiProc is a fixture /proc after a Mirai-style start: 100 is the
// started sample (unlinked its file, renamed itself), 200 its daemon child
// (forked, no exec, renamed, re-parented to init), 300 a child that exec'd
// sh, 400 an unrelated shell.
func miraiProc(t *testing.T, tmpDest string) string {
	return procTree(t, map[string]map[string]string{
		"100": {"exe": tmpDest + "/mirai (deleted)", "stat": "100 (qjwhdsa) S 900 0", "comm": "qjwhdsa\n", "cmdline": tmpDest + "/mirai\x00"},
		"200": {"exe": tmpDest + "/mirai (deleted)", "stat": "200 (xkqjdhsa) S 1 0", "comm": "xkqjdhsa\n", "cmdline": "dvrHelper\x00"},
		"300": {"exe": "/usr/bin/dash", "stat": "300 (sh) S 100 0", "comm": "sh\n", "cmdline": "sh\x00-c\x00x\x00"},
		"400": {"exe": "/usr/bin/bash", "stat": "400 (bash) S 1 0", "comm": "bash\n", "cmdline": "bash\x00"},
	})
}

func TestForkOnlyChildOfTheSampleIsReportedWithItsCommAndForkParent(t *testing.T) {
	root := miraiProc(t, tmpDest)
	tree := newSampleTree(tmpDest)
	tree.observe(Proc{PID: 100, PPID: 900, Name: "mirai", Path: tmpDest + "/mirai (deleted)"})
	l := newLineage(root, tree)
	t0 := time.Now()
	l.fork(200, 100, t0) // the daemon child: never execs
	l.fork(300, 100, t0) // fork-and-exec: not fork-only
	l.exec(300)
	l.fork(401, 400, t0) // the analyst's shell: not the sample's
	l.fork(250, 100, t0) // forked and gone (reaped) before it was read
	if got := l.due(t0.Add(forkExecGrace / 2)); len(got) != 0 {
		t.Fatalf("reported before the grace: %+v", got)
	}
	got := l.due(t0.Add(forkExecGrace))
	if len(got) != 2 {
		t.Fatalf("%d records, want 200 and 250: %+v", len(got), got)
	}
	p, parent := got[0][0], got[0][1]
	if p.PID != 200 || p.PPID != 100 || p.Name != "xkqjdhsa" || p.Path != tmpDest+"/mirai (deleted)" ||
		p.Cmdline != "dvrHelper" || p.Note != noteForked || p.kind != kindForked || parent != (Proc{PID: 100, Name: "mirai"}) {
		t.Fatalf("fork record %+v, parent %+v", p, parent)
	}
	ev := procEventOf(p, parent)
	if ev.ProcessName != "xkqjdhsa" || ev.ParentProcessId != 100 || ev.ParentProcessName != "mirai" || ev.Note != noteForked {
		t.Fatalf("event %+v", ev)
	}
	if g := got[1][0]; g.PID != 250 || g.Name != "mirai" || g.Path != tmpDest+"/mirai (deleted)" || g.Note != noteForkedGone {
		t.Fatalf("gone fork record %+v", g)
	}
	if !tree.has(200) || !tree.has(300) || tree.has(401) {
		t.Fatal("tree: the sample's children must be in it, the shell's not")
	}
	// A reused PID forked by an outsider leaves the tree.
	l.fork(200, 400, t0)
	if tree.has(200) {
		t.Fatal("PID 200 reused by the shell's child is still in the sample tree")
	}
}

func TestRenamesOfTheSampleAreReportedAndBounded(t *testing.T) {
	root := miraiProc(t, tmpDest)
	tree := newSampleTree(tmpDest)
	tree.observe(Proc{PID: 100, PPID: 900, Path: tmpDest + "/mirai (deleted)"}, Proc{PID: 400, PPID: 1, Path: "/usr/bin/bash"})
	l := newLineage(root, tree)
	now := time.Now()
	p, ok := l.rename(100, "qjwhdsa", now)
	if !ok || p.PID != 100 || p.PPID != 900 || p.Name != "qjwhdsa" || p.Path != tmpDest+"/mirai (deleted)" || p.kind != kindRenamed || p.Note != noteRenamed("qjwhdsa") {
		t.Fatalf("rename = %+v, %v", p, ok)
	}
	if _, ok := l.rename(400, "x", now); ok {
		t.Fatal("rename of a process outside the sample tree reported")
	}
	// A child still in its fork grace: its fork record will carry the name.
	l.fork(200, 100, now)
	if _, ok := l.rename(200, "xkqjdhsa", now); ok {
		t.Fatal("rename of a pending fork reported on its own")
	}
	// A process renaming itself in a loop: renamesPerProc, then silence.
	n := 1
	for range 10 {
		if _, ok := l.rename(100, "spin", now); ok {
			n++
		}
	}
	if n != renamesPerProc {
		t.Fatalf("%d renames of one PID reported, want %d", n, renamesPerProc)
	}
	// Many processes renaming at once: renameBurst, then one per renameEvery.
	for pid := uint32(1000); pid < 1100; pid++ {
		tree.observe(Proc{PID: pid, PPID: 100})
	}
	l2 := newLineage(root, tree)
	got := 0
	for pid := uint32(1000); pid < 1100; pid++ {
		if _, ok := l2.rename(pid, "r", now); ok {
			got++
		}
	}
	if _, ok := l2.rename(1099, "r2", now.Add(renameEvery)); got != renameBurst || !ok {
		t.Fatalf("burst let %d through (want %d), refill %v", got, renameBurst, ok)
	}
}

// One card per PID: a fork record and a poll of the same child, in
// either order, report it once; the later exec of a new image is new.
func TestForkRecordAndPollOfOnePIDReportItOnce(t *testing.T) {
	fork := Proc{PID: 200, PPID: 100, Name: "xkqjdhsa", Path: tmpDest + "/mirai (deleted)", Cmdline: "dvrHelper", Note: noteForked, kind: kindForked}
	poll := Proc{PID: 200, PPID: 1, Name: "mirai", Path: tmpDest + "/mirai (deleted)", Cmdline: "dvrHelper"}
	var d procDiff
	d.New(nil)
	if !d.Saw(fork) {
		t.Fatal("fork record dropped")
	}
	if ev := d.New([]Proc{poll}); len(ev) != 0 {
		t.Fatalf("poll repeated the forked child: %+v", ev)
	}
	if d.Saw(fork) {
		t.Fatal("fork record reported twice")
	}
	// A poll whose /proc read began before the fork lands after the record:
	// the poll after it, which has the child, must not report it again.
	var d3 procDiff
	d3.New(nil)
	d3.Saw(fork)
	d3.New(nil) // the stale snapshot
	if ev := d3.New([]Proc{poll}); len(ev) != 0 {
		t.Fatalf("poll after a stale snapshot repeated the forked child: %+v", ev)
	}
	var d2 procDiff
	d2.New(nil)
	if ev := d2.New([]Proc{poll}); len(ev) != 1 {
		t.Fatalf("poll: %+v", ev)
	}
	if d2.Saw(fork) {
		t.Fatal("fork record repeated a child the poll had")
	}
	if !d2.Saw(Proc{PID: 200, PPID: 1, Name: "busybox", Path: "/tmp/busybox", Cmdline: "busybox telnetd"}) {
		t.Fatal("the child's later exec of a new image dropped")
	}
}

// fakeLineage replays a Mirai-style start through a real lineage over a
// fixture /proc, as the Linux proc connector would.
type fakeLineage struct {
	dest  string
	root  string
	start chan struct{}
	after func() // the child shows in the process table (polls) from now on
}

func (f fakeLineage) Watch(ctx context.Context, fn func(p, parent Proc)) error {
	panic("the agent must use watchLineage when the source offers it")
}

func (f fakeLineage) watchLineage(ctx context.Context, t procTracker, fn func(p, parent Proc)) error {
	select {
	case <-ctx.Done():
		return nil
	case <-f.start:
	}
	l := newLineage(f.root, t)
	now := time.Now()
	agent := Proc{PID: 900, Name: "cherry-agent"}
	fn(Proc{PID: 100, PPID: 900, Name: "mirai", Path: f.dest + "/mirai", Cmdline: f.dest + "/mirai"}, agent)
	if p, ok := l.rename(100, "qjwhdsa", now); ok {
		fn(p, agent)
	}
	l.fork(200, 100, now)
	if p, ok := l.rename(200, "xkqjdhsa", now); ok {
		fn(p, agent) // must not happen: a second card for 200
	}
	for _, r := range l.due(now.Add(forkExecGrace)) {
		fn(r[0], r[1])
	}
	f.after()
	<-ctx.Done()
	return nil
}

// End to end in the agent: the sample's exec, its rename and its
// daemonized fork-only child each reach the host exactly once, and the
// poller, which finds the child alive afterwards, adds no second card.
func TestForkOnlyChildAndRenameOfTheSampleReachTheHostOnce(t *testing.T) {
	h := newHost(t, makeZip(t, map[string]string{"a": "b"}))
	dest := filepath.Join(t.TempDir(), "home", "Desktop", "temp")
	src := &fakeSrc{procs: []Proc{{PID: 1, Name: "systemd"}, {PID: 900, PPID: 1, Name: "cherry-agent"}}}
	// The child is alive at every poll after its fork record (the parent
	// exited): as on a real guest, where the record comes 200 ms after
	// the fork and the poll every 2 s.
	ex := fakeLineage{dest: dest, root: miraiProc(t, dest), start: make(chan struct{}), after: func() {
		src.set(func(f *fakeSrc) {
			f.procs = append(f.procs, Proc{PID: 200, PPID: 1, Name: "mirai", Path: dest + "/mirai (deleted)", Cmdline: "dvrHelper"})
		})
	}}
	a, err := New(Config{
		BaseURL: h.srv.URL, Dest: dest, Sources: Sources{Procs: src, Net: src, Reg: src, Execs: ex},
		PollIdle: 5 * time.Millisecond, PollActive: 5 * time.Millisecond, TreeEvery: time.Hour, SniffEvery: 20 * time.Millisecond, Logf: t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	h.session.Store("s1")
	time.Sleep(60 * time.Millisecond) // baselines
	close(ex.start)
	ids := func() map[uint32][]ProcEvent {
		h.mu.Lock()
		defer h.mu.Unlock()
		out := map[uint32][]ProcEvent{}
		for _, b := range h.posts["proc"] {
			var evs []ProcEvent
			json.Unmarshal(b, &evs)
			for _, e := range evs {
				out[e.Id] = append(out[e.Id], e)
			}
		}
		return out
	}
	// Exec-watcher records are posted in batches every execFlush (250 ms).
	waitFor(t, "the watcher's records", func() bool { g := ids(); return len(g[100]) >= 2 && len(g[200]) > 0 })
	time.Sleep(100 * time.Millisecond) // several more polls with the child alive
	cancel()
	<-done
	got := ids()
	if c := got[200]; len(c) != 1 || c[0].ProcessName != "xkqjdhsa" || c[0].ParentProcessId != 100 || c[0].Note != noteForked {
		t.Fatalf("child 200: %+v, want one fork record named by its comm; all %+v", c, got)
	}
	if c := got[100]; len(c) != 2 || c[0].ProcessName != "mirai" || c[1].ProcessName != "qjwhdsa" || c[1].Note != noteRenamed("qjwhdsa") {
		t.Fatalf("sample 100: %+v, want its exec then its rename", c)
	}
}

// Which processes are the sample's: run from the extraction folder (also
// once unlinked), naming a file in it (a script under /bin/sh), or a child
// of one; never a process that only shares a name prefix with the folder.
func TestSampleTreeRootsAndDescendants(t *testing.T) {
	tree := newSampleTree(tmpDest)
	tree.observe(
		Proc{PID: 10, PPID: 1, Path: tmpDest + "/mirai (deleted)", Cmdline: "dvrHelper"}, // argv overwritten
		Proc{PID: 11, PPID: 900, Path: "/usr/bin/dash", Cmdline: "/bin/sh " + tmpDest + "/run.sh"},
		Proc{PID: 12, PPID: 11, Path: "/usr/bin/curl", Cmdline: "curl x"},
		Proc{PID: 13, PPID: 1, Path: tmpDest + "orary/x", Cmdline: tmpDest + "orary/x"},
		Proc{PID: 14, PPID: 1, Path: "/usr/bin/bash", Cmdline: "bash"},
	)
	for pid, want := range map[uint32]bool{10: true, 11: true, 12: true, 13: false, 14: false} {
		if tree.has(pid) != want {
			t.Errorf("pid %d in tree = %v, want %v", pid, !want, want)
		}
	}
}
