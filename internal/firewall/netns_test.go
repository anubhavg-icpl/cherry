// Contract: kernel-level tests run inside a throwaway network namespace so
// they never touch the host's firewall. Real root: unshare(CLONE_NEWNET) on a
// locked thread. Non-root: unshare(CLONE_NEWUSER) is impossible from a
// multithreaded Go process (EINVAL), so the test re-executes itself under
// `unshare -Urn` (util-linux) instead. Skipped when neither is possible.
//
// The namespace is per-thread: the goroutine stays locked to its OS thread
// for the test's life and the nftables Conn is bound to the namespace fd, so
// the netlink socket cannot land in the host namespace.
package firewall

import (
	"os"
	"os/exec"
	"runtime"
	"testing"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"
)

const inChildEnv = "CHERRY_FW_TEST_IN_USERNS"

// inNetns returns a Conn bound to a fresh netns. The thread is intentionally
// never unlocked: exiting while locked makes Go destroy it instead of reusing
// a thread whose namespace we changed.
func inNetns(t *testing.T) *nftables.Conn {
	t.Helper()
	if os.Geteuid() != 0 {
		reexecInUserns(t) // never returns: skips the parent test
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skipf("cannot create a network namespace: %v", err)
	}
	fd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	conn, err := nftables.New(nftables.WithNetNSFd(fd))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// reexecInUserns runs this one test as fake-root in a new user+net namespace.
func reexecInUserns(t *testing.T) {
	t.Helper()
	if os.Getenv(inChildEnv) != "" {
		t.Skip("child is not root inside the user namespace")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("not root and no `unshare` binary to build a user namespace")
	}
	// Some hosts (e.g. Ubuntu 24.04 CI runners, via AppArmor) forbid
	// unprivileged user namespaces; that is "can't test here", not a failure.
	if out, err := exec.Command("unshare", "-Urn", "true").CombinedOutput(); err != nil {
		t.Skipf("unprivileged user namespaces are disabled here: %v %s", err, out)
	}
	cmd := exec.Command("unshare", "-Urn", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), inChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("test failed in user+net namespace child: %v\n%s", err, out)
	}
	t.Skipf("not root: PASSED in an `unshare -Urn` child process:\n%s", out)
}

func countRules(t *testing.T, conn *nftables.Conn) (tables int, rules map[string]int) {
	t.Helper()
	ts, err := conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		t.Fatal(err)
	}
	rules = map[string]int{}
	for _, tb := range ts {
		if tb.Name != TableName {
			continue
		}
		tables++
		cs, err := conn.ListChains()
		if err != nil {
			t.Fatal(err)
		}
		for _, ch := range cs {
			if ch.Table.Name != TableName {
				continue
			}
			rs, err := conn.GetRules(tb, ch)
			if err != nil {
				t.Fatal(err)
			}
			rules[ch.Name] = len(rs)
		}
	}
	return
}

// Re-running must replace, not append: duplicated drops/redirects accumulate otherwise.
func TestApplyTwiceDoesNotDuplicate(t *testing.T) {
	conn := inNetns(t)
	c := testConfig()
	chains, _ := Ruleset(c)
	for i := 0; i < 2; i++ {
		if err := applyOn(conn, c); err != nil {
			t.Fatalf("apply #%d: %v", i+1, err)
		}
		tables, got := countRules(t, conn)
		if tables != 1 {
			t.Fatalf("apply #%d: %d cherry tables", i+1, tables)
		}
		for _, ch := range chains {
			if got[ch.Name] != len(ch.Rules) {
				t.Errorf("apply #%d: chain %s has %d rules, want %d", i+1, ch.Name, got[ch.Name], len(ch.Rules))
			}
		}
	}
}

func TestRemoveDeletesTableAndToleratesAbsence(t *testing.T) {
	conn := inNetns(t)
	if err := removeOn(conn); err != nil {
		t.Fatalf("remove on empty ns: %v", err)
	}
	if err := applyOn(conn, testConfig()); err != nil {
		t.Fatal(err)
	}
	if err := removeOn(conn); err != nil {
		t.Fatal(err)
	}
	if tables, _ := countRules(t, conn); tables != 0 {
		t.Fatalf("%d tables remain", tables)
	}
}
