//go:build linux

package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// rawForkRenameSleep forks WITHOUT exec, as Mirai does to daemonize. The
// child runs only raw system calls (a forked Go process has one thread and
// must not enter the runtime): prctl(PR_SET_NAME, name), sleep ts1,
// prctl(PR_SET_NAME, name2), sleep ts2, exit. The parent gets the child's
// PID. clone(SIGCHLD) with no stack is fork(2) on every architecture
// (arm64 has no fork system call).
//
//go:norace
//go:nosplit
func rawForkRenameSleep(name, name2 *byte, ts1, ts2 *syscall.Timespec) uintptr {
	r1, _, errno := syscall.RawSyscall6(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
	if errno != 0 || r1 != 0 {
		return r1 // the parent (or a failed clone: 0)
	}
	syscall.RawSyscall6(syscall.SYS_PRCTL, syscall.PR_SET_NAME, uintptr(unsafe.Pointer(name)), 0, 0, 0, 0)
	syscall.RawSyscall(syscall.SYS_NANOSLEEP, uintptr(unsafe.Pointer(ts1)), 0, 0)
	syscall.RawSyscall6(syscall.SYS_PRCTL, syscall.PR_SET_NAME, uintptr(unsafe.Pointer(name2)), 0, 0, 0, 0)
	syscall.RawSyscall(syscall.SYS_NANOSLEEP, uintptr(unsafe.Pointer(ts2)), 0, 0)
	syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
	return 0
}

// TestLineageHelperProcess is the "sample" of the test below, not a test:
// it renames itself through /proc/self/comm, forks a child that renames
// itself through prctl at once (inside its fork grace) and again 600 ms
// later (after its fork record), lives 3 s, prints the child's PID and
// exits at once (the daemonizing parent).
func TestLineageHelperProcess(t *testing.T) {
	if os.Getenv("CHERRY_LINEAGE_HELPER") != "1" {
		t.Skip("helper process for TestRealKernelReportsAForkOnlyChildAndARename")
	}
	time.Sleep(300 * time.Millisecond) // let the watcher read the exec first
	if err := os.WriteFile("/proc/self/comm", []byte("cherrypar"), 0); err != nil {
		fmt.Println("comm:", err)
		os.Exit(1)
	}
	time.Sleep(100 * time.Millisecond)
	name, name2 := append([]byte("cherrykid"), 0), append([]byte("cherrykid2"), 0)
	ts1, ts2 := syscall.Timespec{Nsec: 600e6}, syscall.Timespec{Sec: 2}
	runtime.LockOSThread()
	child := rawForkRenameSleep(&name[0], &name2[0], &ts1, &ts2)
	if child == 0 {
		fmt.Println("fork failed")
		os.Exit(1)
	}
	fmt.Println(child)
	os.Exit(0)
}

// #36 + lineage.go against the real kernel: a fork-only child of the
// sample, renamed by prctl, is reported once, named by its new comm, with
// the forking sample as parent; its later prctl rename and the sample's own
// /proc/self/comm rename are reported (both send PROC_EVENT_COMM). The
// poller is kept out (SniffEvery = 1 h after the baseline), so only the
// proc connector can have reported them. Needs root (the connector):
// CHERRY_KERNEL_E2E=1, like TestRealKernelReportsShortLivedProcessesAndFiles.
func TestRealKernelReportsAForkOnlyChildAndARename(t *testing.T) {
	if os.Getenv("CHERRY_KERNEL_E2E") != "1" {
		t.Skip("set CHERRY_KERNEL_E2E=1 (as root)")
	}
	h := newHost(t, makeZip(t, map[string]string{"a": "b"}))
	dest := filepath.Join(t.TempDir(), "Desktop", "temp")
	a, err := New(Config{
		BaseURL: h.srv.URL, Dest: dest, Sources: SystemSources(),
		PollIdle: 50 * time.Millisecond, PollActive: 50 * time.Millisecond, TreeEvery: time.Hour, SniffEvery: time.Hour, Logf: t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	h.session.Store("k2")
	time.Sleep(3 * time.Second) // baselines, connector subscribed

	// The sample runs from the extraction folder, as an autorun sample does.
	sample := filepath.Join(dest, "mirai")
	copyFile(t, os.Args[0], sample)
	cmd := exec.Command(sample, "-test.run=^TestLineageHelperProcess$")
	cmd.Env = append(os.Environ(), "CHERRY_LINEAGE_HELPER=1")
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	cmd.Wait()
	child, err := strconv.ParseUint(strings.TrimSpace(line), 10, 32)
	if err != nil {
		t.Fatalf("helper said %q", line)
	}
	parent := uint32(cmd.Process.Pid)

	var forked, childRenamed, renamed []ProcEvent
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		forked, childRenamed, renamed = nil, nil, nil
		h.mu.Lock()
		for _, b := range h.posts["proc"] {
			var evs []ProcEvent
			json.Unmarshal(b, &evs)
			for _, e := range evs {
				if e.Id == uint32(child) && e.Note == noteRenamed("cherrykid2") {
					childRenamed = append(childRenamed, e)
				} else if e.Id == uint32(child) {
					forked = append(forked, e)
				}
				if e.Id == parent && e.Note != "" {
					renamed = append(renamed, e)
				}
			}
		}
		h.mu.Unlock()
		if len(forked) > 0 && len(renamed) > 0 && len(childRenamed) > 0 {
			break
		}
	}
	time.Sleep(500 * time.Millisecond) // a duplicate would show by now
	t.Logf("child %d: %+v, renames %+v; parent %d renames: %+v", child, forked, childRenamed, parent, renamed)
	if len(forked) != 1 || forked[0].ProcessName != "cherrykid" || forked[0].Note != noteForked || forked[0].ParentProcessId != parent {
		t.Fatalf("fork-only child: %+v, want one record named cherrykid, parent %d", forked, parent)
	}
	if len(renamed) != 1 || renamed[0].ProcessName != "cherrypar" || renamed[0].Note != noteRenamed("cherrypar") {
		t.Fatalf("rename of the sample (/proc/self/comm): %+v", renamed)
	}
	if len(childRenamed) != 1 || childRenamed[0].ProcessName != "cherrykid2" {
		t.Fatalf("later prctl rename of the child: %+v", childRenamed)
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	os.MkdirAll(filepath.Dir(dst), 0o755)
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(f, in); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}
