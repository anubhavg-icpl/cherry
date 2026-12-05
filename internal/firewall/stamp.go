// stamp.go: proof, readable without root, that the rules are in place (#23).
//
// Why a stamp and not a netlink read: listing nftables needs CAP_NET_ADMIN
// and Cherry runs unprivileged. `cherry firewall` (root) writes StampPath
// after Apply and deletes it on -remove. StampPath is on /run, a tmpfs
// cleared at every boot: exactly when the kernel forgets the rules too.
// So "no stamp" means "no rules", and Cherry refuses to start a run: without
// them the guest sits on libvirt's plain NAT, able to reach the LAN, and
// nothing is captured.
//
// RulesVersion: bump it whenever Ruleset changes what it installs, so a
// Cherry upgrade asks for `cherry firewall` again instead of running with the
// old rules (v2 added the DNS redirect, #17).
//
// Limit: a later `nft flush ruleset` or firewalld reload removes the rules
// but not the stamp. The unit (unit.go) re-applies on every boot only.
package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	StampPath    = "/run/cherry/firewall.json"
	RulesVersion = 2
)

// Stamp records what was applied.
type Stamp struct {
	Version   int       `json:"version"`
	Applied   time.Time `json:"applied"`
	Bridge    string    `json:"bridge"`
	Net       string    `json:"net"`
	WAN       string    `json:"wan"`
	GuestPort uint16    `json:"guest_port"`
	ProxyPort uint16    `json:"proxy_port"`
	DNSPort   uint16    `json:"dns_port"`
}

const fixHint = "run `sudo cherry firewall` (and `sudo cherry firewall -install-unit` to keep it across reboots)"

func writeStamp(path string, c Config, now time.Time) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, _ := json.Marshal(Stamp{Version: RulesVersion, Applied: now.UTC(), Bridge: c.Bridge, Net: c.VMNet.String(),
		WAN: c.WAN, GuestPort: c.GuestPort, ProxyPort: c.ProxyPort, DNSPort: c.DNSPort})
	tmp := path + ".part"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func removeStamp(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Check reports whether rules matching this Cherry's ports are applied,
// with an error that tells the analyst how to fix it.
func Check(path string, want Config) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the capture firewall is not applied (rules are lost at every reboot): %s", fixHint)
	}
	if err != nil {
		return fmt.Errorf("cannot read the firewall stamp %s: %v", path, err)
	}
	var s Stamp
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("firewall stamp %s is damaged: %s", path, fixHint)
	}
	if s.Version != RulesVersion || s.Bridge != want.Bridge || s.GuestPort != want.GuestPort ||
		s.ProxyPort != want.ProxyPort || s.DNSPort != want.DNSPort {
		return fmt.Errorf("the capture firewall was applied by a different Cherry version (rules v%d, this one needs v%d): %s", s.Version, RulesVersion, fixHint)
	}
	return nil
}
