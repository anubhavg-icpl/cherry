//go:build linux

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"testing"
)

// Re-running install while the service runs must replace the binary.
// Opening a running executable for writing fails with ETXTBSY on Linux, so a
// plain copy would break every agent update.
func TestInstallBinaryReplacesARunningExecutable(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("ETXTBSY is Linux behaviour")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	dir := t.TempDir()
	dst := filepath.Join(dir, "cherry-agent")
	if err := installBinary(sleep, dst); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(dst, "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	newer := filepath.Join(dir, "new-agent")
	os.WriteFile(newer, []byte("#!/bin/sh\necho v2\n"), 0o755)
	if err := installBinary(newer, dst); err != nil {
		t.Fatalf("replacing the running binary: %v", err)
	}
	if out, err := exec.Command(dst).Output(); err != nil || string(out) != "v2\n" {
		t.Fatalf("installed binary runs %q, %v", out, err)
	}
	if fi, _ := os.Stat(dst); fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if _, err := os.Stat(dst + ".new"); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}
}

// Under sudo, HOME is root's; samples must go to the analyst who ran sudo.
func TestDefaultHomeIsTheSudoUsersHome(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("sudo semantics")
	}
	me, err := user.Current()
	if err != nil || me.Username == "root" {
		t.Skip("needs a non-root user")
	}
	t.Setenv("HOME", "/root")
	t.Setenv("SUDO_USER", me.Username)
	if h := DefaultHome(); h != me.HomeDir {
		t.Fatalf("DefaultHome = %q, want %q", h, me.HomeDir)
	}
	t.Setenv("SUDO_USER", "no-such-user-cherry")
	if h := DefaultHome(); h != "/root" {
		t.Fatalf("unknown sudo user: %q, want $HOME", h)
	}
}

// Mirai unlinks its own file at start. The scanner must report that even
// when the analyst's home holds more entries than one scan may visit
// (fileScanMax): a capped scan reports no deletions in roots it did not
// finish, so the sample's folder must be a root walked, in full, first.
func TestSampleDeletingItselfIsReportedWhenTheHomeOverflowsTheScanCap(t *testing.T) {
	home := t.TempDir()
	sample := filepath.Join(home, "Desktop", "temp", "mirai")
	write(t, sample, "\x7fELF")
	for i := range 60 {
		write(t, filepath.Join(home, ".config", "app", fmt.Sprintf("f%02d", i)), "x")
	}
	s := newFileScanner(FileRoots(home))
	s.max = 40 // the home alone is over it; the real cap is the same rule at 20000
	s.next()
	if err := os.Remove(sample); err != nil {
		t.Fatal(err)
	}
	evs := s.next()
	for _, e := range evs {
		if e.Action == "deleted" && e.Path == sample {
			return
		}
	}
	t.Fatalf("self-deletion of %s not reported: %s", sample, actions(evs))
}
