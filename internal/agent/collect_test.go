package agent

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"testing"

	gnet "github.com/shirou/gopsutil/v4/net"
)

func TestProcDiffReportsOnlyNewPIDs(t *testing.T) {
	var d procDiff
	base := []Proc{{PID: 4, Name: "System"}, {PID: 100, PPID: 4, Name: "svchost.exe"}}
	if got := d.New(base); got != nil {
		t.Fatalf("first tick must be a silent baseline, got %v", got)
	}
	next := append(base,
		Proc{PID: 200, PPID: 100, Name: "Evil.EXE", Path: `C:\x\Evil.exe`, Cmdline: "evil -q"},
		Proc{PID: 201, PPID: 100, Name: "WmiPrvSE.exe"}, // agent-induced noise, must be dropped
	)
	got := d.New(next)
	want := []ProcEvent{{ProcessName: "Evil", Id: 200, Path: `C:\x\Evil.exe`, ParentProcessName: "svchost", ParentProcessId: 100, CommandLine: "evil -q"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
	if got := d.New(next); len(got) != 0 {
		t.Fatalf("unchanged table re-reported %v", got)
	}
}

func TestProcTreeNestsChildrenUnderParents(t *testing.T) {
	procs := []Proc{
		{PID: 1, PPID: 0, Name: "System"},
		{PID: 10, PPID: 1, Name: "explorer.exe", Cmdline: "explorer"},
		{PID: 11, PPID: 10, Name: "cmd.exe"},
		{PID: 12, PPID: 11, Name: "evil.exe"},
		{PID: 13, PPID: 1, Name: "svchost.exe"}, // not under explorer
	}
	tree := buildTree(procs, nil)
	if len(tree) != 1 || tree[0].Name != "explorer.exe" || len(tree[0].Childs) != 1 ||
		tree[0].Childs[0].Name != "cmd.exe" || tree[0].Childs[0].Childs[0].PID != 12 {
		t.Fatalf("bad tree: %+v", tree)
	}
	if b, _ := json.Marshal(tree[0].Childs[0].Childs[0]); string(b) != `{"name":"evil.exe","pid":12,"childs":[]}` {
		t.Fatalf("leaf must carry childs:[] not null: %s", b)
	}
}

func TestProcTreeSurvivesPIDReuseCycle(t *testing.T) {
	// explorer's parent exited and its PID was reused by explorer's own child.
	procs := []Proc{{PID: 10, PPID: 11, Name: "explorer.exe"}, {PID: 11, PPID: 10, Name: "a.exe"}}
	if tree := buildTree(procs, nil); len(tree) != 1 || len(tree[0].Childs) != 1 { // would overflow the stack if unguarded
		t.Fatalf("bad tree: %+v", tree)
	}
}

func TestRegistryDiffReportsChangedValue(t *testing.T) {
	var d regDiff
	run := `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run`
	if got := d.New([]RegValue{{run, "Good", "good.exe"}}); got != nil {
		t.Fatalf("baseline must be silent: %v", got)
	}
	got := d.New([]RegValue{{run, "Good", "good.exe"}, {run, "Bad", "bad.exe"}})
	if want := []RegEvent{{run, "Bad", "bad.exe"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("new value: got %v", got)
	}
	got = d.New([]RegValue{{run, "Good", "hijacked.exe"}, {run, "Bad", "bad.exe"}})
	if want := []RegEvent{{run, "Good", "hijacked.exe"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("changed value must be reported: got %v", got)
	}
}

func TestNetDiffExcludesHostIP(t *testing.T) {
	a := netip.MustParseAddr
	d := netDiff{hostIP: "192.168.122.1"}
	procs := []Proc{{PID: 7, Name: "evil.exe"}}
	if got := d.New(nil, procs); got != nil {
		t.Fatalf("baseline must be silent: %v", got)
	}
	conns := []Conn{
		{a("192.168.122.50"), a("192.168.122.1"), 50000, 8000, "Established", 7}, // agent -> host: capture channel
		{a("0.0.0.0"), a("0.0.0.0"), 445, 0, "Listen", 4},                        // unspecified local
		{a("::"), a("::"), 135, 0, "Listen", 4},                                  // unspecified v6
		{a("192.168.122.50"), a("203.0.113.9"), 50001, 443, "Established", 7},    // the real finding
		{a("192.168.122.50"), a("203.0.113.10"), 50002, 80, "SynSent", 999},      // owner already gone
	}
	got := d.New(conns, procs)
	if len(got) != 2 || got[0].RemoteAddress != "203.0.113.9" || got[0].OwningProcessName != "evil" ||
		got[0].Protocol != "TCP" || got[1].OwningProcessName != "Unknown" {
		t.Fatalf("got %+v", got)
	}
	// Same socket, new State: Compare-Object semantics report it again.
	conns[3].State = "TimeWait"
	if got := d.New(conns, procs); len(got) != 1 || got[0].State != "TimeWait" {
		t.Fatalf("state change not reported: %+v", got)
	}
}

// Host cards show State verbatim; gopsutil's "TIME_WAIT" must read like the
// Get-NetTCPConnection value the analyst docs describe.
func TestGopsutilRowsKeepPowerShellStateNamesAndSkipBadAddrs(t *testing.T) {
	got := fromGopsutil([]gnet.ConnectionStat{
		{Laddr: gnet.Addr{IP: "192.168.222.2", Port: 49700}, Raddr: gnet.Addr{IP: "8.8.8.8", Port: 443}, Status: "TIME_WAIT", Pid: 42},
		{Laddr: gnet.Addr{IP: "::ffff:192.168.222.2", Port: 1}, Raddr: gnet.Addr{IP: "::1", Port: 2}, Status: "ESTABLISHED", Pid: 7},
		{Laddr: gnet.Addr{IP: "", Port: 1}, Raddr: gnet.Addr{IP: "1.1.1.1", Port: 2}, Status: "ESTABLISHED", Pid: 8},
	})
	if len(got) != 2 {
		t.Fatalf("got %d rows, want 2 (unparseable row dropped): %+v", len(got), got)
	}
	if got[0].State != "TimeWait" || got[0].RemotePort != 443 || got[0].PID != 42 {
		t.Fatalf("row 0 = %+v", got[0])
	}
	if !got[1].LocalAddr.Is4() || got[1].State != "Established" {
		t.Fatalf("v4-mapped local addr not unmapped or state wrong: %+v", got[1])
	}
}
