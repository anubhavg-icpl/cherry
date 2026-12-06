//go:build linux || windows

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// #36/#37 against the real kernel: the agent with its real SystemSources
// (proc connector + fanotify on Linux, the NT Kernel Logger on Windows)
// and a fake host. Twenty processes that each live a few milliseconds,
// and a file written and deleted in one command, must all be reported.
// Needs root / Administrator, so it runs only with CHERRY_KERNEL_E2E=1
// (on throwaway cloud VMs of each OS; see AGENTS.md).
func TestRealKernelReportsShortLivedProcessesAndFiles(t *testing.T) {
	if os.Getenv("CHERRY_KERNEL_E2E") != "1" {
		t.Skip("set CHERRY_KERNEL_E2E=1 (as root / Administrator)")
	}
	src := SystemSources()
	if src.Execs == nil || src.FileWrites == nil {
		t.Fatal("no kernel event sources on this OS")
	}
	h := newHost(t, makeZip(t, map[string]string{"a": "b"}))
	watch := t.TempDir()
	a, err := New(Config{
		BaseURL: h.srv.URL, Dest: filepath.Join(watch, "dest"), Sources: src, Files: []FileRoot{{Dir: watch, Depth: 2}},
		PollIdle: 50 * time.Millisecond, PollActive: 50 * time.Millisecond, TreeEvery: time.Hour, Logf: t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	h.session.Store("k1")
	time.Sleep(6 * time.Second) // process and file baselines, trace start

	ghost := filepath.Join(watch, "cherry-ghost")
	for i := range 20 {
		var c *exec.Cmd
		if runtime.GOOS == "windows" {
			c = exec.Command("cmd", "/c", "exit", fmt.Sprintf("cherry-flash-%d", i))
		} else {
			c = exec.Command("sh", "-c", ":", fmt.Sprintf("cherry-flash-%d", i))
		}
		c.Run()
	}
	if runtime.GOOS == "windows" {
		script := filepath.Join(t.TempDir(), "ghost.cmd") // outside the watched folder
		os.WriteFile(script, []byte("@echo cherry ghost> \""+ghost+"\"\r\n@del \""+ghost+"\"\r\n"), 0o644)
		if out, err := exec.Command("cmd", "/c", script).CombinedOutput(); err != nil {
			t.Fatalf("ghost script: %v %s", err, out)
		}
	} else if out, err := exec.Command("sh", "-c", "printf 'cherry ghost' > \"$0\"; rm -f \"$0\"", ghost).CombinedOutput(); err != nil {
		t.Fatalf("ghost: %v %s", err, out)
	}
	if _, err := os.Stat(ghost); err == nil {
		t.Fatal("the ghost file was not deleted: the test proves nothing")
	}

	var flashes map[string]bool
	var ghostEv *FileEvent
	var pids []string // pid:index, to diagnose a dropped one
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		flashes, ghostEv, pids = map[string]bool{}, nil, nil
		h.mu.Lock()
		for _, b := range h.posts["proc"] {
			var evs []ProcEvent
			json.Unmarshal(b, &evs)
			for _, e := range evs {
				if e.CommandLine == "" {
					pids = append(pids, fmt.Sprintf("%d:%s:nocmd", e.Id, e.ProcessName))
				}
				if i := strings.Index(e.CommandLine, "cherry-flash-"); i >= 0 {
					flashes[e.CommandLine[i:]] = true
					pids = append(pids, fmt.Sprintf("%d:%s", e.Id, e.CommandLine[i+13:]))
				}
			}
		}
		for _, b := range h.posts["file"] {
			var evs []FileEvent
			json.Unmarshal(b, &evs)
			for _, e := range evs {
				if strings.EqualFold(e.Path, ghost) && e.Action == "created" {
					ghostEv = &e
				}
			}
		}
		h.mu.Unlock()
		if len(flashes) == 20 && ghostEv != nil {
			break
		}
	}
	t.Logf("flash pids %v", pids)
	t.Logf("%s: %d of 20 short-lived processes; ghost file event: %+v", runtime.GOOS, len(flashes), ghostEv)
	if len(flashes) != 20 || ghostEv == nil {
		h.mu.Lock()
		t.Fatalf("missing: %d/20 processes, ghost %v; file posts %d, proc posts %d", len(flashes), ghostEv != nil, len(h.posts["file"]), len(h.posts["proc"]))
	}
}
