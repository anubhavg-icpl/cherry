// Package guestos is the one list of guest operating systems Cherry can run.
//
// Invariants:
//   - Name is the only OS identifier on the wire and on disk: it becomes the
//     libvirt domain/network names and the disk file name, so it must stay
//     [a-z0-9-] and an entry must never be renamed once VMs exist for it.
//   - Every package that accepts an OS name (vm, web) validates it here; the
//     UI's <select id="os"> lists the same names (internal/web/static/index.html).
package guestos

// Family decides the agent build, the install command and the VM tuning.
type Family string

const (
	Windows Family = "windows"
	Linux   Family = "linux"
)

type OS struct {
	Name     string // "win11", "linux-deb", ...
	Label    string // shown to the analyst
	Family   Family
	DiskSize string // qemu-img size for a fresh install
}

// The Linux entries are per package family, not per distribution: what the
// agent installs into (systemd, the CA store, the package formats samples
// arrive in) differs by family. Any systemd distribution of that family works.
var all = []OS{
	{"win11", "Windows 11", Windows, "64G"},
	{"win10", "Windows 10", Windows, "40G"},
	{"linux-deb", "Linux, deb family (Debian, Ubuntu)", Linux, "30G"},
	{"linux-rpm", "Linux, rpm family (Fedora, Rocky, Alma)", Linux, "30G"},
}

// All returns the supported guests in display order.
func All() []OS { return append([]OS(nil), all...) }

// Lookup returns the guest named name.
func Lookup(name string) (OS, bool) {
	for _, o := range all {
		if o.Name == name {
			return o, true
		}
	}
	return OS{}, false
}

// Names is the list for error messages: "win11, win10, linux-deb, linux-rpm".
func Names() string {
	s := ""
	for i, o := range all {
		if i > 0 {
			s += ", "
		}
		s += o.Name
	}
	return s
}
