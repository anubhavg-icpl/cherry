// unit.go: `cherry firewall -install-unit` / `-remove-unit` (#23).
//
// The unit is a oneshot that runs this same binary's `firewall` command at
// boot (and `-remove` on stop), after the network is online, so the WAN is
// detected then: a laptop that changes uplinks between boots still gets the
// right one, unless -wan was given at install time, which is then fixed.
// systemctl is run directly (no shell) to reload and enable it.
package firewall

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	UnitName = "cherry-firewall.service"
	unitDir  = "/etc/systemd/system"
)

// systemdQuote quotes one ExecStart word (systemd.service "Command lines"):
// double quotes with C-style escapes, and % doubled for specifier
// expansion. Same rules as internal/agent's copy; kept local so the host
// firewall does not import guest code.
func systemdQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "\n", `\n`)
	return `"` + r.Replace(s) + `"`
}

func unitText(exe string, args []string) string {
	cmd := func(extra ...string) string {
		words := append([]string{exe, "firewall"}, extra...)
		for i, w := range words {
			words[i] = systemdQuote(w)
		}
		return strings.Join(words, " ")
	}
	return `[Unit]
Description=Cherry sandbox capture firewall (nftables table inet ` + TableName + `)
Documentation=https://github.com/anubhavg-icpl/cherry/blob/master/docs/GETSTARTED.md
Wants=network-online.target
After=network-online.target
Before=libvirtd.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=` + cmd(args...) + `
ExecStop=` + cmd("-remove") + `

[Install]
WantedBy=multi-user.target
`
}

// installUnit writes the unit for exe with the given firewall args into dir.
func installUnit(dir, exe string, args []string) (string, error) {
	path := filepath.Join(dir, UnitName)
	tmp := path + ".part"
	if err := os.WriteFile(tmp, []byte(unitText(exe, args)), 0o644); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// selfPath is the real path of the running binary: the unit must not depend
// on a symlink or PATH lookup that can change after install.
func selfPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}
