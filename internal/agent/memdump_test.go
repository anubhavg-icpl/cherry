package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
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
