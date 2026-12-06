//go:build linux

// sys_linux.go: the live Linux observers and the systemd installer.
//
// Install is the target of the bootstrap in vm.InstallCommand
// (`sudo cherry-agent install -host <ip>`) and is idempotent like the Windows
// one: re-running it replaces the binary, refreshes the CA and the unit, and
// restarts the service. The service runs as root (it must read every
// process's /proc entries and every user's autostart files); -home names the
// analyst whose Desktop receives samples.
package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/config"
)

// SystemSources returns the live observers for this OS.
func SystemSources() Sources { return LinuxSources("/") }

// LinuxSources is SystemSources with the autostart files read under fsRoot
// instead of "/". Processes and connections are always the live ones; the
// e2e test uses it to run the real agent on a Linux host without writing
// into the host's own /etc.
func LinuxSources(fsRoot string) Sources {
	return Sources{Procs: procfs{"/proc"}, Net: gopsutilNet{}, Reg: persistSource{fsRoot}, TreeRoot: linuxTreeRoot,
		Execs: procConnector{"/proc"}, FileWrites: fanotifyWatch{}}
}

type procfs struct{ root string }

func (p procfs) Processes() ([]Proc, error) { return readProcs(p.root) }

// RunAsService reports handled=false: systemd runs the agent as a plain
// foreground process and stops it with SIGTERM.
func RunAsService(string, func(ctx context.Context)) (bool, error) { return false, nil }

// DefaultHome is the analyst's home: under sudo, the invoking user's, not
// root's (sudo resets HOME to /root on Debian, Ubuntu and Fedora).
func DefaultHome() string {
	if name := os.Getenv("SUDO_USER"); name != "" && name != "root" {
		if u, err := user.Lookup(name); err == nil {
			return u.HomeDir
		}
	}
	h, _ := os.UserHomeDir()
	if os.Geteuid() == 0 { // root without SUDO_USER: a package install
		if f, err := os.Open("/etc/passwd"); err == nil {
			defer f.Close()
			if g := guessHome(f, func(d string) bool { fi, err := os.Stat(d); return err == nil && fi.IsDir() }); g != "" {
				return g
			}
		}
	}
	return h
}

func init() { handOver = handOverTo }

// handOverTo makes dest (home/Desktop/temp) and everything in it belong to
// the owner of home, and makes regular files executable so the analyst can
// launch a sample. Nothing is executed here.
func handOverTo(dest string) error {
	desktop := filepath.Dir(dest)
	fi, err := os.Stat(filepath.Dir(desktop))
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	uid, gid := int(st.Uid), int(st.Gid)
	if err := os.Lchown(desktop, uid, gid); err != nil { // created by MkdirAll as root when missing
		return err
	}
	return filepath.WalkDir(dest, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := os.Lchown(p, uid, gid); err != nil {
			return err
		}
		if d.Type().IsRegular() {
			return os.Chmod(p, 0o755)
		}
		return nil
	})
}

// === install / uninstall ===

func Install(hostIP, home string, o ServiceOptions) error {
	if o.Screen { // first: a unit that could never start must not be half-installed, and this needs no root to say
		return ErrNoBuiltinScreen
	}
	if os.Geteuid() != 0 {
		return errors.New("install must run as root (sudo)")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemd (systemctl) is required on the guest")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	bin := linuxBin
	if packagedBin(self) {
		bin = self // the .deb/.rpm owns it; a copy would outlive the package
	} else if err := installBinary(self, linuxBin); err != nil {
		return err
	}
	if err := trustHostCALinux(fmt.Sprintf("http://%s:%d/ca.cer", hostIP, config.GuestPort)); err != nil {
		return fmt.Errorf("install host CA: %w", err)
	}
	if err := os.WriteFile(linuxUnit, []byte(unitFile(bin, hostIP, home, o)), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", linuxService}, {"restart", linuxService}} {
		if err := systemctl(args...); err != nil {
			return err
		}
	}
	return nil
}

func Uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall must run as root (sudo)")
	}
	if err := systemctl("disable", "--now", linuxService); err != nil {
		return err
	}
	if err := os.Remove(linuxUnit); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return systemctl("daemon-reload")
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %v: %w: %s", args, err, out)
	}
	return nil
}

// installBinary copies src to dst through a temp file and rename: dst may be
// the running service's executable, which cannot be opened for writing
// (ETXTBSY) but can be replaced.
func installBinary(src, dst string) error {
	if a, err := os.Stat(src); err == nil {
		if b, err := os.Stat(dst); err == nil && os.SameFile(a, b) {
			return nil
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// trustHostCALinux puts the host proxy's root CA in the system store (which
// curl, wget, Python, Go and Chromium-on-Fedora use) and in a Firefox policy.
func trustHostCALinux(caURL string) error {
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Get(caURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", caURL, resp.Status)
	}
	der, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return fmt.Errorf("host returned an invalid certificate: %w", err)
	}
	pemBytes := derToPEM(der)
	st, ok := pickTrustStore("/")
	if !ok {
		return errors.New("no known CA store (need ca-certificates on Debian/Ubuntu or ca-certificates/p11-kit on Fedora/RHEL)")
	}
	if err := os.WriteFile(filepath.Join(st.Dir, st.File), pemBytes, 0o644); err != nil {
		return err
	}
	if out, err := exec.Command(st.Update[0], st.Update[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %w: %s", st.Update, err, out)
	}
	if err := os.MkdirAll(firefoxPolicyDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(firefoxPolicyDir, firefoxCAFile), pemBytes, 0o644); err != nil {
		return err
	}
	// Never overwrite an existing policies.json: it may carry the
	// distribution's or the analyst's own policies.
	pol := filepath.Join(firefoxPolicyDir, "policies.json")
	if _, err := os.Stat(pol); errors.Is(err, os.ErrNotExist) {
		return os.WriteFile(pol, firefoxPolicy(), 0o644)
	}
	return nil
}

// FileRoots are the folders watched for file activity (files.go): the
// world-writable drop zones, the analyst's home (caches skipped: browsers
// churn them) and where installers put programs.
//
// ORDER MATTERS: the scan walks roots in this order under one entry cap
// (fileScanMax), and a capped scan reports deletions only in roots it
// walked in full (files.go next). The Desktop, which holds the sample's
// own folder (Desktop/temp), goes FIRST, so a sample deleting its own file
// (Mirai unlinks itself at start) is reported even when the rest of the
// home is too big for the cap. It is walked again inside home: the same
// paths, so nothing is reported twice.
func FileRoots(home string) []FileRoot {
	return []FileRoot{
		{Dir: filepath.Join(home, "Desktop"), Depth: 3}, // = home's Depth 4, one level down
		{Dir: "/tmp", Depth: 3},
		{Dir: "/var/tmp", Depth: 3},
		{Dir: "/dev/shm", Depth: 2},
		{Dir: home, Depth: 4, Skip: []string{".cache", ".mozilla", "snap", ".var", "Trash"}},
		{Dir: "/usr/local/bin", Depth: 0},
		{Dir: "/usr/local/lib", Depth: 1},
		{Dir: "/opt", Depth: 2},
	}
}

func init() { openBrowser, startSample = openBrowserLinux, startSampleLinux }

// openBrowserLinux runs `xdg-open url` as the owner of home, inside their
// desktop session (desktopEnv). It returns once the opener has started.
func openBrowserLinux(url, home string) error {
	opener, err := exec.LookPath("xdg-open")
	if err != nil {
		return errors.New("xdg-open not found (install xdg-utils)")
	}
	return runAsOwner(home, []string{opener, url}, home, true)
}

// startSampleLinux executes a sample as the owner of home, in their
// desktop session when there is one (a cloud guest has none: then with a
// plain login environment). A file without the execute bit or an ELF/#!
// header is run by /bin/sh, as `sh file` from a terminal would.
func startSampleLinux(path, home string) error {
	if err := os.Chmod(path, 0o755); err != nil {
		return err
	}
	argv := []string{path}
	if head, err := readHead(path, 4); err != nil || !(bytes.HasPrefix(head, []byte("\x7fELF")) || bytes.HasPrefix(head, []byte("#!"))) {
		argv = []string{"/bin/sh", path}
	}
	return runAsOwner(home, argv, filepath.Dir(path), false)
}

func readHead(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, n)
	k, err := io.ReadFull(f, b)
	return b[:k], err
}

// runAsOwner starts argv as the owner of home (never root), with their
// supplementary groups and, when there is one, their desktop session's
// environment; needDesktop makes a missing session an error. It returns
// once the process has started and reaps it in the background.
func runAsOwner(home string, argv []string, dir string, needDesktop bool) error {
	fi, err := os.Stat(home)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return fmt.Errorf("%s is not a user's home", home)
	}
	u, err := user.LookupId(strconv.Itoa(int(st.Uid)))
	if err != nil {
		return err
	}
	runtimeDir := fmt.Sprintf("/run/user/%d", st.Uid)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = dir
	if ents, err := os.ReadDir(runtimeDir); err == nil {
		names := make([]string, len(ents))
		for i, e := range ents {
			names[i] = e.Name()
		}
		cmd.Env = desktopEnv(int(st.Uid), u.Username, home, runtimeDir, names, func(p string) bool { _, err := os.Stat(p); return err == nil })
	} else if needDesktop {
		return fmt.Errorf("no desktop session for %s (log in on the VM screen first): %v", u.Username, err)
	} else {
		cmd.Env = []string{"HOME=" + home, "USER=" + u.Username, "LOGNAME=" + u.Username, "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}
	}
	// The user's supplementary groups too (video, audio, ...): an empty list
	// would be applied otherwise.
	var groups []uint32
	if gids, err := u.GroupIds(); err == nil {
		for _, g := range gids {
			if n, err := strconv.ParseUint(g, 10, 32); err == nil {
				groups = append(groups, uint32(n))
			}
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: &syscall.Credential{Uid: st.Uid, Gid: st.Gid, Groups: groups}}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait() // reap; the browser may outlive the opener
	return nil
}
