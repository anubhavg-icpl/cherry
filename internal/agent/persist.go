// persist.go: the Linux counterpart of the registry watch: files a program
// writes to survive a reboot or to run when a user logs in.
//
// Each watched file is reported as one RegValue (Path = directory, Name =
// file name, Value = what it says) so it travels as a "reg" event and the
// regDiff baseline/diff semantics apply unchanged: a file that appears, or
// whose content changes, is reported. The host recognises Linux rows by a
// Path starting with "/" (analysis.regCard).
//
// No build tag: the root is a parameter, so tests run against a fixture tree.
// Locations, with their MITRE ATT&CK technique:
//
//	cron (T1053.003)            /etc/crontab, /etc/cron.*, user crontabs (deb: crontabs/, rpm: cron/)
//	systemd (T1543.002)         system and user unit directories, including *.wants symlinks
//	init scripts (T1037.004)    /etc/rc.local, /etc/init.d
//	shell config (T1546.004)    profile and rc files, system-wide and per user
//	XDG autostart (T1547.013)   /etc/xdg/autostart, ~/.config/autostart
//	ld.so preload (T1574.006)   /etc/ld.so.preload, /etc/ld.so.conf.d
//	SSH keys (T1098.004)        authorized_keys for root and every user
//	sudoers (T1548.003)         /etc/sudoers, /etc/sudoers.d
//	udev rules (T1546.017)      /etc/udev/rules.d
//	package hooks (T1546.016)   /etc/apt/apt.conf.d, /etc/dnf/plugins
package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// persistGlobs are relative to the root; filepath.Glob syntax. "home/*" is
// every user's home; root's home is listed on its own.
var persistGlobs = []string{
	"etc/crontab", "etc/anacrontab", "etc/cron.d/*", "etc/cron.hourly/*", "etc/cron.daily/*",
	"etc/cron.weekly/*", "etc/cron.monthly/*", "var/spool/cron/*", "var/spool/cron/crontabs/*",
	"etc/systemd/system/*", "etc/systemd/system/*/*", "etc/systemd/user/*", "etc/systemd/user/*/*",
	"root/.config/systemd/user/*", "root/.config/systemd/user/*/*",
	"home/*/.config/systemd/user/*", "home/*/.config/systemd/user/*/*",
	"etc/rc.local", "etc/init.d/*",
	"etc/profile", "etc/profile.d/*", "etc/bash.bashrc", "etc/bashrc", "etc/environment", "etc/zsh/zshrc",
	"root/.bashrc", "root/.profile", "root/.bash_profile", "root/.bash_login", "root/.zshrc",
	"home/*/.bashrc", "home/*/.profile", "home/*/.bash_profile", "home/*/.bash_login", "home/*/.zshrc",
	"etc/xdg/autostart/*", "root/.config/autostart/*", "home/*/.config/autostart/*",
	"etc/ld.so.preload", "etc/ld.so.conf.d/*",
	"root/.ssh/authorized_keys", "home/*/.ssh/authorized_keys",
	"etc/sudoers", "etc/sudoers.d/*",
	"etc/udev/rules.d/*",
	"etc/apt/apt.conf.d/*", "etc/dnf/plugins/*",
}

const (
	persistShow = 2048    // bytes of a file shown as its value
	persistHash = 1 << 20 // bytes hashed: changes past persistShow still re-report
)

type persistSource struct{ root string }

// Values never fails as a whole: unreadable entries are skipped.
func (s persistSource) Values() ([]RegValue, error) {
	var out []RegValue
	seen := map[string]bool{}
	for _, g := range persistGlobs {
		matches, _ := filepath.Glob(filepath.Join(s.root, g)) // only ErrBadPattern, and the globs are constant
		for _, m := range matches {
			if seen[m] {
				continue
			}
			seen[m] = true
			v, ok := describeFile(m)
			if !ok {
				continue
			}
			rel, err := filepath.Rel(s.root, m)
			if err != nil {
				continue
			}
			guest := "/" + filepath.ToSlash(rel)
			out = append(out, RegValue{Path: pathDir(guest), Name: pathBase(guest), Value: v})
		}
	}
	return out, nil
}

func pathDir(p string) string  { return p[:strings.LastIndexByte(p, '/')+1] }
func pathBase(p string) string { return p[strings.LastIndexByte(p, '/')+1:] }

// describeFile is the value shown for one file: its text, the target of a
// symlink (systemd enables units by symlinking them into *.wants), or a size
// and hash for binary or long content. Directories are not values.
func describeFile(path string) (string, bool) {
	fi, err := os.Lstat(path)
	if err != nil || fi.IsDir() {
		return "", false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		t, err := os.Readlink(path)
		if err != nil {
			return "", false
		}
		return "-> " + t, true
	}
	if !fi.Mode().IsRegular() {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, persistHash))
	if err != nil {
		return "", false
	}
	if bytes.IndexByte(b, 0) < 0 && utf8.Valid(b) && len(b) <= persistShow {
		return string(b), true
	}
	sum := sha256.Sum256(b)
	tag := fmt.Sprintf("(%d bytes, sha256 %s)", fi.Size(), hex.EncodeToString(sum[:8]))
	if bytes.IndexByte(b, 0) >= 0 { // text config files never hold NUL
		return "binary " + tag, true
	}
	head := b[:min(len(b), persistShow)]
	return strings.ToValidUTF8(string(head), "?") + "\n... " + tag, true
}
