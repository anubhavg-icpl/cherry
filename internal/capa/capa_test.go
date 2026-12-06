package capa

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The real capa on a real ELF: library rules dropped, ATT&CK and MBC kept.
func TestRealCapaOnAnELF(t *testing.T) {
	exe, err := exec.LookPath("capa")
	if err != nil {
		t.Skip("capa not on PATH")
	}
	b, err := os.ReadFile("/usr/bin/true")
	if err != nil {
		t.Skip(err)
	}
	p := filepath.Join(t.TempDir(), "sample")
	os.WriteFile(p, b, 0o644)
	caps, err := Runner{Exe: exe}.Analyze(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	var env *Capability
	for i, c := range caps {
		if c.Name == "contain loop" {
			t.Fatalf("library rule kept: %+v", caps)
		}
		if c.Name == "query environment variable" {
			env = &caps[i]
		}
	}
	if env == nil || len(env.ATTACK) == 0 || !strings.HasPrefix(env.ATTACK[0], "T1082 ") || len(env.MBC) == 0 || !strings.HasPrefix(env.MBC[0], "E1082 Discovery::") {
		t.Fatalf("capabilities: %+v", caps)
	}
}

// The queue analyses PE/ELF files only, one at a time, in order, and skips
// (never blocks) past its backlog.
func TestQueueAnalysesExecutablesOnlyAndNeverBlocks(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "capa")
	release := filepath.Join(dir, "go")
	// The stub waits for the release file, so the first job holds the worker.
	os.WriteFile(stub, []byte("#!/bin/sh\nwhile [ ! -e "+release+" ]; do sleep 0.02; done\n"+
		`echo '{"rules":{"get hostname":{"meta":{"name":"get hostname","namespace":"host-interaction/os/hostname","attack":[],"mbc":[{"id":"C0001","objective":"Discovery","behavior":"Hostname"}]}},"contain loop":{"meta":{"name":"contain loop","lib":true}}}}'`+"\n"), 0o755)
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(content), 0o644)
		return p
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan string, 10)
	var skipped []string
	q := NewQueue(ctx, Runner{Exe: stub}, 1, func(session, sha string, caps []Capability) {
		if len(caps) != 1 || caps[0].Name != "get hostname" || caps[0].MBC[0] != "C0001 Discovery::Hostname" {
			t.Errorf("caps: %+v", caps)
		}
		got <- session + "/" + sha
	}, func(f string, a ...any) { skipped = append(skipped, f) })
	q.Enqueue("s1", write("a.txt", "#!/bin/sh\necho hi"), "text")
	q.Enqueue("s1", write("a.exe", "MZ\x90\x00"), "pe")
	time.Sleep(100 * time.Millisecond) // the worker takes "pe" and waits in the stub
	q.Enqueue("s1", write("b.elf", "\x7fELF\x02"), "elf")
	q.Enqueue("s1", write("c.elf", "\x7fELF\x02"), "elf2") // backlog (1) is full: skipped
	if len(skipped) != 1 {
		t.Fatalf("skipped: %v", skipped)
	}
	os.WriteFile(release, nil, 0o644)
	for _, want := range []string{"s1/pe", "s1/elf"} {
		select {
		case g := <-got:
			if g != want {
				t.Fatalf("got %s, want %s", g, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no result for %s", want)
		}
	}
	select {
	case g := <-got:
		t.Fatalf("unexpected %s", g)
	case <-time.After(300 * time.Millisecond):
	}
}
