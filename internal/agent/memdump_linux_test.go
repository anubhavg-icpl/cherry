//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// fillPattern writes a seeded byte stream (an LCG) straight into b, so the
// bytes exist nowhere else in the writer's memory: not in its heap, not in
// its binary. A dump that contains them read the mapping b is.
func fillPattern(b []byte, seed uint32) {
	x := seed | 1
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = byte(x >> 24)
	}
}

// TestMemdumpHelperProcess is the child of the test below, not a test: it
// does what a UPX stub does (an anonymous mapping, written, then made
// r-x), says "ready" and waits to be killed.
func TestMemdumpHelperProcess(t *testing.T) {
	if os.Getenv("CHERRY_MEMDUMP_HELPER") != "1" {
		t.Skip("helper process for TestLinuxDumpHasTheCodeAChildUnpackedIntoAnonymousMemory")
	}
	seed, _ := strconv.ParseUint(os.Getenv("CHERRY_MEMDUMP_SEED"), 10, 32)
	mem, err := syscall.Mmap(-1, 0, 1<<16, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		fmt.Println("mmap:", err)
		os.Exit(1)
	}
	fillPattern(mem, uint32(seed))
	if err := syscall.Mprotect(mem, syscall.PROT_READ|syscall.PROT_EXEC); err != nil {
		fmt.Println("mprotect:", err)
		os.Exit(1)
	}
	fmt.Println("ready")
	time.Sleep(time.Minute)
	os.Exit(0)
}

// The real reader against a real process: the bytes a child unpacked into
// an anonymous r-x mapping (the UPX shape a packed Mirai has) are in its
// dump. Runs unprivileged: Yama ptrace_scope 1 still lets a parent read its
// own child's /proc/<pid>/mem; under a stricter scope it skips.
func TestLinuxDumpHasTheCodeAChildUnpackedIntoAnonymousMemory(t *testing.T) {
	seed := uint32(time.Now().UnixNano())
	cmd := exec.Command(os.Args[0], "-test.run=^TestMemdumpHelperProcess$")
	cmd.Env = append(os.Environ(), "CHERRY_MEMDUMP_HELPER=1", fmt.Sprintf("CHERRY_MEMDUMP_SEED=%d", seed))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	if line, _ := bufio.NewReader(out).ReadString('\n'); line != "ready\n" {
		t.Fatalf("helper said %q", line)
	}
	pid := uint32(cmd.Process.Pid)
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		t.Fatal(err)
	}
	var dump bytes.Buffer
	n, err := osDumpMemory(pid, exe, &dump, dropMax)
	if errors.Is(err, os.ErrPermission) {
		t.Skipf("cannot read a child's memory here (Yama ptrace_scope > 1?): %v", err)
	}
	if err != nil || n == 0 {
		t.Fatalf("dump: %d regions, %v", n, err)
	}
	want := make([]byte, 1<<16)
	fillPattern(want, seed)
	if !bytes.Contains(dump.Bytes(), want) {
		t.Fatalf("the unpacked anonymous r-x mapping is not in the %d-byte dump (%d regions)", dump.Len(), n)
	}
	if dump.Len() > dropMax {
		t.Fatalf("dump of %d bytes over the cap", dump.Len())
	}
}
