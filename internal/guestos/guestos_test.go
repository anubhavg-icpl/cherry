package guestos

import (
	"regexp"
	"testing"
)

// Names become libvirt domain names and file names (vm.vmName, diskPath):
// anything outside [a-z0-9-] would break those or escape the disks dir.
func TestNamesAreSafeForFileAndDomainNames(t *testing.T) {
	ok := regexp.MustCompile(`^[a-z0-9-]+$`)
	seen := map[string]bool{}
	for _, o := range All() {
		if !ok.MatchString(o.Name) || seen[o.Name] {
			t.Errorf("bad or duplicate name %q", o.Name)
		}
		seen[o.Name] = true
		if o.Family != Windows && o.Family != Linux || o.DiskSize == "" || o.Label == "" {
			t.Errorf("%s: incomplete entry %+v", o.Name, o)
		}
	}
	for _, n := range []string{"win10", "win11", "linux-deb", "linux-rpm"} {
		if _, ok := Lookup(n); !ok {
			t.Errorf("Lookup(%q) failed", n)
		}
	}
	if _, ok := Lookup("../win10"); ok {
		t.Error("Lookup accepted a path")
	}
}
