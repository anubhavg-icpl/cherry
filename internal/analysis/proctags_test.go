package analysis

import (
	"strings"
	"testing"

	"github.com/anubhavg-icpl/cherry/internal/session"
)

func node(t *testing.T, v View, pid string) ProcNode {
	t.Helper()
	for _, n := range v.Tree {
		if n.PID == pid {
			return n
		}
	}
	t.Fatalf("no node %s in %+v", pid, v.Tree)
	return ProcNode{}
}

// RemcosRAT (5b0248d1...) excluded itself from Defender from a PowerShell
// child: that child is the malicious node, not the loader that started it.
func TestDefenderExclusionMarksTheChildMaliciousAndNotItsParent(t *testing.T) {
	v := enricher(t).Build([]session.Event{
		ev(500, "proctree", `[]`),
		ev(1000, "proc", `{"ProcessName":"remcos","Id":300,"ParentProcessName":"explorer","ParentProcessId":100,"CommandLine":"C:\\Users\\u\\remcos.exe"}`),
		ev(1100, "proc", `{"ProcessName":"powershell","Id":"0310","ParentProcessName":"remcos","ParentProcessId":300,"CommandLine":"powershell Add-MpPreference -ExclusionPath C:\\Users\\u"}`),
		ev(2000, "proctree", `[{"name":"explorer.exe","pid":100,"childs":[{"name":"remcos.exe","pid":300,"childs":[{"name":"powershell.exe","pid":310,"childs":[]}]}]}]`),
	}, 0)
	ps := node(t, v, "310")
	if ps.Level != "malicious" || ps.Score != 5 || ids(ps.Tags) != "T1685,T1059.001" {
		t.Fatalf("powershell node: %+v", ps)
	}
	if p := node(t, v, "300"); p.Level != "" || len(p.Tags) != 0 || p.Score != 0 {
		t.Fatalf("its parent must stay unmarked: %+v", p)
	}
}

// A family named by YARA in a process's memory dump is shown on that
// process; the dump's hostile Process string plays no part in it.
func TestMemoryDumpFamilyIsShownOnItsProcess(t *testing.T) {
	h := strings.Repeat("ab", 32)
	v := enricher(t).Build([]session.Event{
		ev(500, "proctree", `[]`),
		ev(1000, "drop", `{"SHA256":"`+h+`"}`),
		ev(1001, "memdump", `{"Process":"<img src=x>","PID":300,"SHA256":"`+h+`","Reason":"exit"}`),
		ev(1100, "yara", `{"SHA256":"`+h+`","Matches":[{"rule":"Remcos_mem","family":"Remcos"}]}`),
		ev(2000, "proctree", `[{"name":"explorer.exe","pid":100,"childs":[{"name":"remcos.exe","pid":300,"childs":[]}]}]`),
	}, 0)
	n := node(t, v, "300")
	if len(n.Families) != 1 || n.Families[0] != "Remcos" || n.Level != "malicious" {
		t.Fatalf("remcos node: %+v", n)
	}
	if n := node(t, v, "100"); len(n.Families) != 0 || n.Level != "" {
		t.Fatalf("explorer took the dump: %+v", n)
	}
}

// An event's PID that is not in the tree (an exited process, a forged
// PID) puts its techniques on no node; an event naming no process at all
// (a Run key write) is never pinned on one either.
func TestCardWhosePIDIsNotInTheTreeIsAttributedToNoOne(t *testing.T) {
	v := enricher(t).Build([]session.Event{
		ev(500, "proctree", `[]`),
		ev(1000, "proc", `{"ProcessName":"vssadmin","Id":999,"ParentProcessId":300,"CommandLine":"vssadmin delete shadows /all"}`),
		ev(1001, "reg", `{"PSPath":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","Name":"x","Value":"x.exe"}`),
		ev(1002, "net", `{"RemoteAddress":"8.8.8.8","RemotePort":4444,"OwningProcess":"1; rm","OwningProcessName":"x"}`),
		ev(2000, "proctree", `[{"name":"explorer.exe","pid":100,"childs":[{"name":"remcos.exe","pid":300,"childs":[]}]},{"name":"x","pid":1,"childs":[]}]`),
	}, 0)
	if v.Verdict.Level != "malicious" {
		t.Fatalf("the session still counts it: %+v", v.Verdict)
	}
	for _, n := range v.Tree {
		if n.Level != "" || len(n.Tags) != 0 || n.Score != 0 {
			t.Fatalf("node %s took someone else's evidence: %+v", n.PID, n)
		}
	}
}
