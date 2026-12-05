package firewall

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func stampCfg() Config {
	return Config{Bridge: "cherry0", VMNet: netip.MustParsePrefix("192.168.222.0/24"), WAN: "eth0",
		GuestPort: 8000, ProxyPort: 8080, DNSPort: 8053}
}

// #23: no stamp (fresh boot) must refuse with the fix; a stamp from this
// Cherry passes; one from older rules or other ports must ask to re-apply.
func TestCheckRefusesMissingOrStaleRulesWithTheFix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "cherry", "firewall.json")
	if err := Check(path, stampCfg()); err == nil || !strings.Contains(err.Error(), "sudo cherry firewall") {
		t.Fatalf("missing stamp: %v", err)
	}
	if err := writeStamp(path, stampCfg(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := Check(path, stampCfg()); err != nil {
		t.Fatalf("fresh stamp: %v", err)
	}
	newer := stampCfg()
	newer.DNSPort = 9053
	if err := Check(path, newer); err == nil || !strings.Contains(err.Error(), "different Cherry version") {
		t.Fatalf("other ports: %v", err)
	}
	b, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(b), `"version":2`, `"version":1`, 1)), 0o644)
	if err := Check(path, stampCfg()); err == nil || !strings.Contains(err.Error(), "rules v1") {
		t.Fatalf("old rules: %v", err)
	}
	os.WriteFile(path, []byte("{"), 0o644)
	if err := Check(path, stampCfg()); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("damaged: %v", err)
	}
	if err := removeStamp(path); err != nil {
		t.Fatal(err)
	}
	if err := removeStamp(path); err != nil {
		t.Fatalf("removing twice: %v", err)
	}
	if err := Check(path, stampCfg()); err == nil {
		t.Fatal("removed stamp still passes")
	}
}

// The unit re-runs this binary at boot with the analyst's flags only, and
// quotes paths with spaces and %; systemd itself must accept it.
func TestUnitReappliesAtBootAndSystemdAcceptsIt(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "my tools", "cher%ry")
	os.MkdirAll(filepath.Dir(exe), 0o755)
	os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755)
	path, err := installUnit(dir, exe, []string{"-net", "192.168.222.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	unit := string(b)
	for _, want := range []string{
		`ExecStart="` + filepath.Join(dir, "my tools", "cher%%ry") + `" "firewall" "-net" "192.168.222.0/24"`,
		`ExecStop="` + filepath.Join(dir, "my tools", "cher%%ry") + `" "firewall" "-remove"`,
		"Type=oneshot", "RemainAfterExit=yes", "After=network-online.target", "WantedBy=multi-user.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "-wan") {
		t.Errorf("WAN pinned although not given (must be re-detected each boot):\n%s", unit)
	}
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		t.Skip("systemd-analyze not installed")
	}
	if out, err := exec.Command("systemd-analyze", "verify", path).CombinedOutput(); err != nil {
		t.Fatalf("systemd rejects the unit: %v\n%s", err, out)
	}
}

func TestRemoveAndUnitFlagsAreExclusive(t *testing.T) {
	for _, args := range [][]string{{"-remove", "-install-unit"}, {"-install-unit", "-remove-unit"}, {"-remove", "-remove-unit"}} {
		if err := Run(args); err == nil || !strings.Contains(err.Error(), "exclusive") {
			t.Errorf("%v: %v", args, err)
		}
	}
}
