// Package packaging holds the .deb/.rpm definition of the Linux guest agent
// (nfpm.yaml, scripts/); this test builds both and checks what a guest's
// package manager will see, and runs the maintainer scripts against a stub.
package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Dir(filepath.Dir(f))
}

func run(t *testing.T, dir string, env []string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

// #14: both packages put the static agent at /usr/bin/cherry-agent (the path
// agent.packagedBin expects), depend on ca-certificates and systemd, carry
// the licenses, and run the install/uninstall scripts.
func TestPackagesInstallTheAgentWhereItExpectsToBe(t *testing.T) {
	if _, err := exec.LookPath("nfpm"); err != nil {
		t.Skip("nfpm not installed (just package fetches a pinned one)")
	}
	root, work := repoRoot(t), t.TempDir()
	// nfpm resolves contents relative to its working directory: stage a copy.
	for _, f := range []string{"LICENSE-MIT", "LICENSE-APACHE", "NOTICE"} {
		b, _ := os.ReadFile(filepath.Join(root, f))
		os.WriteFile(filepath.Join(work, f), b, 0o644)
	}
	run(t, root, []string{"GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0"}, "go", "build", "-trimpath", "-o", filepath.Join(work, "bin", "cherry-agent-linux"), "./cmd/cherry-agent")
	run(t, root, nil, "cp", "-r", filepath.Join(root, "packaging"), filepath.Join(work, "packaging"))
	out := filepath.Join(work, "dist")
	os.MkdirAll(out, 0o755)
	for _, p := range []string{"deb", "rpm"} {
		run(t, work, []string{"CHERRY_VERSION=1.2.3"}, "nfpm", "package", "-f", "packaging/nfpm.yaml", "-p", p, "-t", out)
	}
	deb, rpm := filepath.Join(out, "cherry-agent_1.2.3-1_amd64.deb"), filepath.Join(out, "cherry-agent-1.2.3-1.x86_64.rpm")

	if _, err := exec.LookPath("bsdtar"); err == nil {
		data := run(t, out, nil, "sh", "-c", `ar p "$0" data.tar.gz | bsdtar -tvf -`, deb)
		if !strings.Contains(data, "-rwxr-xr-x") || !strings.Contains(data, "./usr/bin/cherry-agent") || !strings.Contains(data, "NOTICE") {
			t.Errorf("deb contents:\n%s", data)
		}
		control := run(t, out, nil, "sh", "-c", `ar p "$0" control.tar.gz | bsdtar -xOf - ./control ./postinst ./prerm`, deb)
		for _, want := range []string{"Package: cherry-agent", "Version: 1.2.3-1", "Depends: ca-certificates, systemd", `install -host "$host"`, `"$bin" uninstall`} {
			if !strings.Contains(control, want) {
				t.Errorf("deb control lacks %q:\n%s", want, control)
			}
		}
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		db := []string{"--dbpath", t.TempDir()}
		files := run(t, out, nil, "rpm", append(db, "-qlp", rpm)...)
		reqs := run(t, out, nil, "rpm", append(db, "-qpR", rpm)...)
		scripts := run(t, out, nil, "rpm", append(db, "-qp", "--scripts", rpm)...)
		if !strings.Contains(files, "/usr/bin/cherry-agent\n") || !strings.Contains(reqs, "ca-certificates") || !strings.Contains(reqs, "systemd") ||
			!strings.Contains(scripts, "postinstall scriptlet") || !strings.Contains(scripts, "preuninstall scriptlet") {
			t.Errorf("rpm:\n%s\n%s\n%s", files, reqs, scripts)
		}
	}
}

// The scripts run the agent's own installer, never fail the package
// transaction, and uninstall only on removal: an upgrade must keep the
// service (deb passes "upgrade", rpm %preun passes 1).
func TestMaintainerScriptsInstallAndRemoveOnlyWhenTheyShould(t *testing.T) {
	root, dir := repoRoot(t), t.TempDir()
	log := filepath.Join(dir, "calls")
	stub := filepath.Join(dir, "cherry-agent")
	os.WriteFile(stub, []byte("#!/bin/sh\necho \"$*\" >> \""+log+"\"\n[ \"$1\" != fail-install ] && [ \"$CHERRY_FAIL\" != 1 ]\n"), 0o755)
	script := func(name string, env []string, args ...string) {
		t.Helper()
		cmd := exec.Command("sh", append([]string{filepath.Join(root, "packaging", "scripts", name)}, args...)...)
		cmd.Env = append(os.Environ(), append(env, "CHERRY_AGENT="+stub)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s %v must exit 0 (it would break the package manager): %v\n%s", name, args, err, out)
		}
	}
	script("postinstall.sh", nil, "configure")
	script("postinstall.sh", []string{"CHERRY_FAIL=1"}, "1") // host unreachable: still exit 0
	for _, a := range []string{"upgrade", "1", "failed-upgrade"} {
		script("preremove.sh", nil, a)
	}
	script("preremove.sh", nil, "remove")
	script("preremove.sh", nil, "0")
	b, _ := os.ReadFile(log)
	if got := strings.TrimSpace(string(b)); got != "install -host auto\ninstall -host auto\nuninstall\nuninstall" {
		t.Fatalf("calls:\n%s", got)
	}
}
