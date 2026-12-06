package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var winSys = []string{`C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`}

func TestChooseTargets(t *testing.T) {
	const sample = `C:\Users\a\Desktop\temp\invoice.exe`
	rule := targetRule{Self: 900, Sample: sample, Dest: `C:\Users\a\Desktop\temp`, SystemDirs: winSys}
	baseline := map[uint32]string{4: "System", 500: "explorer.exe", 600: "svchost.exe", 900: "cherry-agent.exe"}
	old := []Proc{{PID: 4, Name: "System"}, {PID: 500, Name: "explorer.exe", Path: `C:\Windows\explorer.exe`},
		{PID: 600, Name: "svchost.exe", Path: `C:\Windows\System32\svchost.exe`},
		{PID: 900, Name: "cherry-agent.exe", Path: `C:\Program Files\Cherry\cherry-agent.exe`}}
	smp := Proc{PID: 1000, PPID: 500, Name: "invoice.exe", Path: sample}
	pids := func(ps []Proc) []uint32 {
		out := []uint32{}
		for _, p := range ps {
			out = append(out, p.PID)
		}
		return out
	}
	for _, c := range []struct {
		name string
		cur  []Proc
		want []uint32
	}{
		{"hollowed_regasm_child_of_the_sample_is_dumped_though_under_SystemRoot",
			[]Proc{smp, {PID: 1001, PPID: 1000, Name: "RegAsm.exe", Path: `C:\Windows\Microsoft.NET\Framework\v4.0.30319\RegAsm.exe`}},
			[]uint32{1000, 1001}},
		{"grandchildren_of_the_sample_are_dumped",
			[]Proc{smp, {PID: 1001, PPID: 1000, Name: "cmd.exe", Path: `C:\Windows\System32\cmd.exe`},
				{PID: 1002, PPID: 1001, Name: "MSBuild.exe", Path: `C:\Windows\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe`}},
			[]uint32{1000, 1001, 1002}},
		{"processes_alive_at_the_baseline_are_not_dumped", old, []uint32{}},
		{"new_system_process_outside_the_tree_is_not_dumped",
			[]Proc{smp, {PID: 1100, PPID: 600, Name: "WmiPrvSE.exe", Path: `C:\Windows\System32\wbem\WmiPrvSE.exe`}},
			[]uint32{1000}},
		{"new_process_outside_system_dirs_is_dumped_though_not_in_the_tree",
			[]Proc{smp, {PID: 1200, PPID: 600, Name: "svc.exe", Path: `C:\Users\a\AppData\Roaming\svc.exe`}},
			[]uint32{1000, 1200}},
		{"the_agent_and_its_launcher_are_not_dumped_but_the_sample_below_it_is",
			[]Proc{{PID: 1300, PPID: 900, Name: "cmd.exe", Path: `C:\Windows\System32\cmd.exe`, Cmdline: `cmd /c start "" ` + sample},
				{PID: 1301, PPID: 1300, Name: "wscript.exe", Path: `C:\Windows\System32\wscript.exe`}},
			[]uint32{1301}},
		{"a_recycled_pid_with_a_new_image_is_new",
			[]Proc{{PID: 600, PPID: 500, Name: "evil.exe", Path: `C:\Users\a\evil.exe`}},
			[]uint32{600}},
		{"a_pid_reuse_cycle_ends",
			[]Proc{{PID: 1000, PPID: 1001, Name: "invoice.exe", Path: sample}, {PID: 1001, PPID: 1000, Name: "x.exe", Path: `C:\Windows\x.exe`}},
			[]uint32{1000, 1001}},
		{"unreadable_processes_outside_the_tree_are_skipped",
			[]Proc{{PID: 1400, PPID: 600, Name: "protected.exe"}}, []uint32{}},
		{"werfault_reporting_the_sample_is_in_its_tree_but_not_dumped",
			[]Proc{smp, {PID: 1500, PPID: 1000, Name: "WerFault.exe", Path: `C:\Windows\System32\WerFault.exe`,
				Cmdline: `C:\Windows\system32\WerFault.exe -u -p 1000 -s 2612`}},
			[]uint32{1000}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cur := append(append([]Proc(nil), old...), c.cur...)
			if got := pids(chooseTargets(baseline, cur, rule)); !slices.Equal(got, c.want) {
				t.Fatalf("targets %v, want %v", got, c.want)
			}
		})
	}
}

func TestPlanRegions(t *testing.T) {
	const sysRoot, main = `C:\Windows`, `C:\Windows\Microsoft.NET\Framework\v4.0.30319\RegAsm.exe`
	r := func(base, size uint64, prot, typ uint32, file string) memRegion {
		return memRegion{Base: base, Size: size, State: memCommit, Protect: prot, Type: typ, File: file}
	}
	bases := func(ms []memRegion) []uint64 {
		out := []uint64{}
		for _, m := range ms {
			out = append(out, m.Base)
		}
		return out
	}
	for _, c := range []struct {
		name string
		in   []memRegion
		max  int64
		want []uint64
	}{
		{"guard_noaccess_and_execute_only_pages_are_skipped", []memRegion{
			r(0x1000, 10, pageReadWrite|pageGuard, memPrivate, ""),
			r(0x2000, 10, pageNoAccess, memPrivate, ""),
			r(0x3000, 10, pageExecute, memPrivate, ""),
			r(0x4000, 10, pageReadWrite, memPrivate, "")}, 1 << 20, []uint64{0x4000}},
		{"reserved_and_mapped_regions_are_skipped", []memRegion{
			{Base: 0x1000, Size: 10, State: 0x2000, Protect: pageReadWrite, Type: memPrivate},
			r(0x2000, 10, pageReadOnly, memMapped, ""),
			r(0x3000, 10, pageReadOnly, memPrivate, "")}, 1 << 20, []uint64{0x3000}},
		{"system_modules_are_skipped_but_the_hollowed_main_image_is_kept", []memRegion{
			r(0x1000, 10, pageExecuteRead, memImage, `C:\Windows\System32\ntdll.dll`),
			r(0x2000, 10, pageExecuteRead, memImage, main),
			r(0x3000, 10, pageExecuteRead, memImage, `C:\Users\a\evil.dll`),
			r(0x4000, 10, pageExecuteRead, memImage, "")}, 1 << 20, []uint64{0x2000, 0x3000, 0x4000}},
		{"executable_first_then_private_writable_then_the_rest", []memRegion{
			r(0x1000, 10, pageReadOnly, memPrivate, ""),
			r(0x2000, 10, pageReadWrite, memPrivate, ""),
			r(0x3000, 10, pageExecuteReadWrite, memPrivate, ""),
			r(0x4000, 10, pageReadWrite, memImage, `C:\Users\a\evil.exe`)}, 1 << 20, []uint64{0x3000, 0x2000, 0x1000, 0x4000}},
		{"the_cap_cuts_the_last_region_and_drops_the_rest", []memRegion{
			r(0x1000, 10, pageExecuteRead, memPrivate, ""),
			r(0x2000, 10, pageReadWrite, memPrivate, ""),
			r(0x3000, 10, pageReadWrite, memPrivate, "")}, 15, []uint64{0x1000, 0x2000}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := planRegions(c.in, sysRoot, main, c.max)
			if !slices.Equal(bases(got), c.want) {
				t.Fatalf("regions %#x, want %#x", bases(got), c.want)
			}
			var total int64
			for _, m := range got {
				total += int64(m.Size)
			}
			if total > c.max {
				t.Fatalf("planned %d bytes over the cap %d", total, c.max)
			}
		})
	}
}

// The host-side reader is written against this exact shape.
func TestMemdumpEventIsTheHostContract(t *testing.T) {
	b, _ := json.Marshal(MemdumpEvent{Process: "asyncrat.exe", PID: 5472, Path: `C:\Users\a\asyncrat.exe`,
		SHA256: "ab", Size: 123456, Regions: 17, Reason: reasonExit})
	want := `{"Process":"asyncrat.exe","PID":5472,"Path":"C:\\Users\\a\\asyncrat.exe","SHA256":"ab","Size":123456,"Regions":17,"Reason":"exit"}`
	if string(b) != want {
		t.Fatalf("memdump event\n got %s\nwant %s", b, want)
	}
}

// End to end in the agent: an autorun session dumps the started sample,
// uploads the bytes as a memory: drop and reports it once; a later round
// with unchanged memory sends nothing again.
func TestAutorunSampleMemoryIsUploadedOnceAsMemoryDrop(t *testing.T) {
	h := newHost(t, makeZip(t, map[string]string{"payload.exe": "MZ"}))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /autorun", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("payload.exe")) })
	mux.Handle("/", h.srv.Config.Handler)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dest := filepath.Join(t.TempDir(), "home", "Desktop", "temp")
	src := &fakeSrc{procs: []Proc{{PID: 1, Name: "init"}}}
	var dumps atomic.Int32
	a, _ := New(Config{BaseURL: srv.URL, Dest: dest, Sources: Sources{Procs: src, Net: src, Reg: src},
		PollIdle: 5 * time.Millisecond, PollActive: 5 * time.Millisecond, TreeEvery: time.Hour, SniffEvery: 5 * time.Millisecond,
		Logf: t.Logf, DumpDir: t.TempDir(), MemdumpAt: []time.Duration{20 * time.Millisecond, 80 * time.Millisecond},
		StartSample: func(p, _ string) error {
			src.set(func(f *fakeSrc) { f.procs = append(f.procs, Proc{PID: 77, PPID: 1, Name: "payload.exe", Path: p}) })
			return nil
		},
		DumpMemory: func(pid uint32, _ string, w io.Writer, max int64) (int, error) {
			dumps.Add(1)
			_, err := w.Write([]byte("unpacked payload"))
			return 1, err
		}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	h.session.Store("s1")
	waitFor(t, "two dump rounds", func() bool { return dumps.Load() >= 2 })
	h.session.Store("no")
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done

	h.mu.Lock()
	defer h.mu.Unlock()
	if got := string(h.drops["memory:77:payload.exe"]); got != "unpacked payload" {
		t.Fatalf("drop memory:77:payload.exe = %q; drops %v", got, h.drops)
	}
	if n := len(h.posts["memdump"]); n != 1 {
		t.Fatalf("%d memdump posts, want 1 (same bytes twice)", n)
	}
	var ev MemdumpEvent
	json.Unmarshal(h.posts["memdump"][0], &ev)
	// sha256("unpacked payload")
	if ev.PID != 77 || ev.Process != "payload.exe" || ev.Reason != reasonInterval || ev.Size != 16 || ev.Regions != 1 ||
		ev.SHA256 != "87a44e6bafcee16ef817390e2da5208cdadbd30394cf395f222b56854c36dd48" {
		t.Fatalf("event %+v", ev)
	}
}

// The lab's crashes are only dumpable while WER holds the process: the
// trigger is WerFault.exe's "-p <pid>". Command lines are the exact ones
// seen on Windows Server 2025 (Snake Keylogger PID 4636, AsyncRAT 5472).
func TestWerFaultNamesTheCrashingSampleProcess(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		pid  uint32
		want bool
	}{
		{`WerFault.exe -u -p 4636 -s 2612`, 4636, true},
		{`WerFault.exe -pss -s 388 -p 4636 -ip 4636`, 4636, true},
		{`WerFault.exe -u -p 5472 -s 1100`, 5472, true},
		{`C:\Windows\system32\WerFault.exe -u -p 4636 -s 2612`, 4636, true},
		{`"C:\Program Files\x y\WerFault.exe" -u -p 4636 -s 2612`, 4636, true},
		{`WerFault.exe -u -P 4636 -s 2612`, 4636, true},
		{`WerFault.exe -pss -s 388 -ip 4636`, 0, false}, // -pss / -ip are not -p
		{`WerFault.exe -s 388 -p`, 0, false},
		{`WerFault.exe -u -p x4636 -s 2612`, 0, false},
		{`WerFault.exe -u -p 0 -s 2612`, 0, false},
		{`WerFault.exe -u -p 99999999999 -s 2612`, 0, false},
		{``, 0, false},
	} {
		pid, ok := crashedPID(c.cmd)
		if pid != c.pid || ok != c.want {
			t.Errorf("crashedPID(%q) = %d, %v; want %d, %v", c.cmd, pid, ok, c.pid, c.want)
		}
	}
}

// memdumpRun runs one autorun session whose sample (PID 4636) appears at
// the start; script then changes the process table while it runs. The
// fake dumper reads only processes still in the table, like the real one.
func memdumpRun(t *testing.T, early, at []time.Duration, script func(src *fakeSrc)) (h *fakeHost, dumped func() []uint32) {
	t.Helper()
	h = newHost(t, makeZip(t, map[string]string{"snake.exe": "MZ"}))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /autorun", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("snake.exe")) })
	mux.Handle("/", h.srv.Config.Handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	dest := filepath.Join(t.TempDir(), "home", "Desktop", "temp")
	src := &fakeSrc{procs: []Proc{{PID: 4, Name: "System"}, {PID: 388, PPID: 4, Name: "svchost.exe", Path: `C:\Windows\System32\svchost.exe`}}}
	var mu sync.Mutex
	var pids []uint32
	started := make(chan struct{}, 1)
	a, _ := New(Config{BaseURL: srv.URL, Dest: dest, Sources: Sources{Procs: src, Net: src, Reg: src},
		PollIdle: 5 * time.Millisecond, PollActive: 5 * time.Millisecond, TreeEvery: time.Hour, SniffEvery: 5 * time.Millisecond,
		Logf: t.Logf, DumpDir: t.TempDir(), MemdumpAt: at, MemdumpEarly: early,
		StartSample: func(p, _ string) error {
			src.set(func(f *fakeSrc) { f.procs = append(f.procs, Proc{PID: 4636, PPID: 388, Name: "snake.exe", Path: p}) })
			started <- struct{}{}
			return nil
		},
		DumpMemory: func(pid uint32, _ string, w io.Writer, max int64) (int, error) {
			alive := false
			src.set(func(f *fakeSrc) {
				for _, p := range f.procs {
					alive = alive || p.PID == pid
				}
			})
			if !alive {
				return 0, errors.New("process gone")
			}
			mu.Lock()
			pids = append(pids, pid)
			mu.Unlock()
			_, err := fmt.Fprintf(w, "memory of %d", pid)
			return 1, err
		}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	h.session.Store("s1")
	<-started
	script(src)
	h.session.Store("no")
	time.Sleep(30 * time.Millisecond)
	cancel()
	<-done
	return h, func() []uint32 { mu.Lock(); defer mu.Unlock(); return append([]uint32(nil), pids...) }
}

func memdumpEvents(t *testing.T, h *fakeHost) []MemdumpEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []MemdumpEvent
	for _, b := range h.posts["memdump"] {
		var ev MemdumpEvent
		if err := json.Unmarshal(b, &ev); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

// The Snake Keylogger lab run, time scaled 1 s -> 10 ms: the sample starts,
// crashes at "t=16 s" (both WerFaults appear), WER finishes 100 ms later
// and the sample is gone; the timed and early dumps are far too late. The
// crash dump must catch it while WER holds it, and WerFault is not dumped.
func TestSampleThatCrashesAt16sIsDumpedBeforeItIsGone(t *testing.T) {
	never := []time.Duration{time.Hour}
	h, dumped := memdumpRun(t, never, never, func(src *fakeSrc) {
		time.Sleep(160 * time.Millisecond)
		src.set(func(f *fakeSrc) {
			f.procs = append(f.procs,
				Proc{PID: 2612, PPID: 4636, Name: "WerFault.exe", Path: `C:\Windows\System32\WerFault.exe`,
					Cmdline: `C:\Windows\system32\WerFault.exe -u -p 4636 -s 2612`},
				Proc{PID: 2700, PPID: 388, Name: "WerFault.exe", Path: `C:\Windows\System32\WerFault.exe`,
					Cmdline: `C:\Windows\system32\WerFault.exe -pss -s 388 -p 4636 -ip 4636`})
		})
		time.Sleep(100 * time.Millisecond)
		src.set(func(f *fakeSrc) { f.procs = f.procs[:2] }) // WER done: the sample and WerFaults are gone
		time.Sleep(50 * time.Millisecond)
	})
	if got := dumped(); !slices.Equal(got, []uint32{4636}) {
		t.Fatalf("dumped PIDs %v, want [4636] once (never WerFault)", got)
	}
	evs := memdumpEvents(t, h)
	if len(evs) != 1 || evs[0].PID != 4636 || evs[0].Reason != reasonExit || evs[0].Process != "snake.exe" {
		t.Fatalf("memdump events %+v, want one exit dump of snake.exe 4636", evs)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.drops["memory:4636:snake.exe"]; !ok {
		t.Fatalf("no memory:4636:snake.exe drop; drops %v", h.drops)
	}
}

// A sample that exits without WER before the first timed round (AsyncRAT
// was gone at ~10 s, the round is at 30 s) is still dumped by its early dump.
func TestSampleThatExitsBeforeTheFirstRoundGetsAnEarlyDump(t *testing.T) {
	h, _ := memdumpRun(t, []time.Duration{30 * time.Millisecond}, []time.Duration{time.Hour}, func(src *fakeSrc) {
		time.Sleep(150 * time.Millisecond)
		src.set(func(f *fakeSrc) { f.procs = f.procs[:2] })
		time.Sleep(20 * time.Millisecond)
	})
	evs := memdumpEvents(t, h)
	if len(evs) != 1 || evs[0].PID != 4636 || evs[0].Reason != reasonInterval {
		t.Fatalf("memdump events %+v, want one early (interval) dump of 4636", evs)
	}
}

// The process cap counts processes: once 16 PIDs hold slots, a crash dump of
// one of them (the sample, dumped early) must still run; a 17th PID must not.
func TestCrashDumpOfAnAlreadyDumpedProcessIsNotRefusedByTheProcessCap(t *testing.T) {
	h := newHost(t, nil)
	a, _ := New(Config{BaseURL: h.srv.URL, Logf: t.Logf})
	calls := map[uint32]int{}
	d := &memdumper{a: a, dir: t.TempDir(), procs: map[uint32]bool{}, rounds: map[string]bool{}, sent: map[string]bool{},
		dump: func(pid uint32, _ string, w io.Writer, _ int64) (int, error) {
			calls[pid]++
			_, err := fmt.Fprintf(w, "memory of %d, call %d", pid, calls[pid]) // never the same bytes twice
			return 1, err
		}}
	ctx := context.Background()
	for pid := uint32(1); pid <= memdumpMaxProcs; pid++ {
		d.dumpOnce(ctx, Proc{PID: pid, Name: "x.exe"}, "early-0", reasonInterval)
	}
	d.dumpOnce(ctx, Proc{PID: 1, Name: "x.exe"}, reasonExit, reasonExit)
	d.dumpOnce(ctx, Proc{PID: memdumpMaxProcs + 1, Name: "y.exe"}, reasonExit, reasonExit)
	if calls[1] != 2 {
		t.Fatalf("PID 1 dumped %d times, want 2 (early + crash share one slot)", calls[1])
	}
	if calls[memdumpMaxProcs+1] != 0 || len(d.procs) != memdumpMaxProcs {
		t.Fatalf("17th process dumped %d times, %d slots used", calls[memdumpMaxProcs+1], len(d.procs))
	}
}
