// linuxsetup.go: the pure parts of the Linux installer (service_linux.go):
// the systemd unit, the CA trust-store choice and the Firefox policy. No
// build tag, so they are unit-tested on any OS; nothing here touches the
// system.
package agent

import (
	"bufio"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	linuxBin     = "/usr/local/bin/cherry-agent"
	linuxUnit    = "/etc/systemd/system/cherry-agent.service"
	linuxService = "cherry-agent.service"
)

// systemdQuote quotes one ExecStart argument (systemd.syntax(7)): double
// quotes with C escapes, and "%" doubled because systemd expands specifiers
// like %h inside ExecStart. A home path is user input.
func systemdQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "\n", `\n`)
	return `"` + r.Replace(s) + `"`
}

// unitFile is the agent's service. Restart=always: the agent is the only
// capture channel, so a crash (or a sample killing it) must not end the run
// silently. After=network-online: it polls the host from the first second.
func unitFile(bin, host, home string, o ServiceOptions) string {
	args := append([]string{bin, "run", "-host", host, "-home", home}, o.Args()...)
	for i, a := range args {
		args[i] = systemdQuote(a)
	}
	return `[Unit]
Description=Cherry guest agent (reports activity to the Cherry host)
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=` + strings.Join(args, " ") + `
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
`
}

// trustStore is one distribution family's system CA store: drop a PEM file
// in Dir, then run Update. Order matters: the first whose Dir exists wins.
type trustStore struct {
	Dir, File string
	Update    []string
}

var trustStores = []trustStore{
	// Debian/Ubuntu: update-ca-certificates reads only *.crt here.
	{"/usr/local/share/ca-certificates", "cherry-ca.crt", []string{"update-ca-certificates"}},
	// Fedora/RHEL/Rocky/Alma (p11-kit).
	{"/etc/pki/ca-trust/source/anchors", "cherry-ca.pem", []string{"update-ca-trust", "extract"}},
}

// pickTrustStore returns the store whose directory exists under root.
func pickTrustStore(root string) (trustStore, bool) {
	for _, s := range trustStores {
		if fi, err := os.Stat(filepath.Join(root, s.Dir)); err == nil && fi.IsDir() {
			return s, true
		}
	}
	return trustStore{}, false
}

func derToPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Firefox on Linux ignores the system store and does not implement the
// ImportEnterpriseRoots policy there; Certificates.Install with a file path
// works. The file sits next to policies.json because the Ubuntu Firefox snap
// may read /etc/firefox/policies but not /usr/local/share.
const (
	firefoxPolicyDir = "/etc/firefox/policies"
	firefoxCAFile    = "cherry-ca.pem"
)

func firefoxPolicy() []byte {
	b, _ := json.MarshalIndent(map[string]any{"policies": map[string]any{
		"Certificates": map[string]any{"Install": []string{firefoxPolicyDir + "/" + firefoxCAFile}},
	}}, "", "  ")
	return append(b, '\n')
}

// defaultGateway reads /proc/net/route (IPv4) and returns the gateway of
// the lowest-metric up default route. On a Cherry guest that is the host:
// libvirt's NAT network routes through the bridge address, where Cherry's
// guest API listens. Used by `-host auto` (package installs, #14).
func defaultGateway(r io.Reader) (netip.Addr, error) {
	const rtfUp, rtfGateway = 0x1, 0x2
	var best netip.Addr
	bestMetric := -1
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err1 := strconv.ParseUint(f[3], 16, 32)
		gw, err2 := strconv.ParseUint(f[2], 16, 32)
		metric, err3 := strconv.Atoi(f[6])
		if err1 != nil || err2 != nil || err3 != nil || flags&(rtfUp|rtfGateway) != rtfUp|rtfGateway || gw == 0 {
			continue
		}
		if bestMetric < 0 || metric < bestMetric {
			// the kernel prints the address in host (little-endian) byte order
			best = netip.AddrFrom4([4]byte{byte(gw), byte(gw >> 8), byte(gw >> 16), byte(gw >> 24)})
			bestMetric = metric
		}
	}
	if !best.IsValid() {
		return netip.Addr{}, errors.New("no default gateway: pass -host <Cherry host IP>")
	}
	return best, sc.Err()
}

// AutoHost resolves `-host auto` from the live routing table (Linux).
func AutoHost() (string, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", errors.New("-host auto needs /proc/net/route (Linux guests); pass -host <Cherry host IP>")
	}
	defer f.Close()
	gw, err := defaultGateway(f)
	return gw.String(), err
}

// guessHome picks the analyst's home from /etc/passwd when nothing names
// the user (a package install under plain root): the first account with a
// login-range UID (1000..59999) whose home exists. "" when there is none.
func guessHome(passwd io.Reader, exists func(string) bool) string {
	sc := bufio.NewScanner(passwd)
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) < 7 {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil || uid < 1000 || uid >= 60000 || !strings.HasPrefix(f[5], "/") {
			continue
		}
		if strings.HasSuffix(f[6], "/nologin") || strings.HasSuffix(f[6], "/false") {
			continue
		}
		if exists(f[5]) {
			return f[5]
		}
	}
	return ""
}

// packagedBin reports whether exe is where the .deb/.rpm puts the agent
// (packaging/nfpm.yaml): then the package manager owns the file, and
// install must run it in place rather than copy it to linuxBin.
func packagedBin(exe string) bool { return exe == "/usr/bin/cherry-agent" }

// desktopEnv is the environment a program needs to reach uid's graphical
// session from a root service: the session bus and display sockets live
// in the user's runtime dir (/run/user/<uid>). runtimeEntries are that
// dir's names. Wayland is preferred when a socket exists; DISPLAY=:0 also
// lets X11 sessions and Xwayland-only apps work. XAUTHORITY is set only
// when the file exists.
func desktopEnv(uid int, user, home, runtimeDir string, runtimeEntries []string, exists func(string) bool) []string {
	env := []string{
		"HOME=" + home, "USER=" + user, "LOGNAME=" + user,
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"XDG_RUNTIME_DIR=" + runtimeDir,
		"DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtimeDir + "/bus",
		"DISPLAY=:0",
	}
	for _, n := range runtimeEntries {
		if strings.HasPrefix(n, "wayland-") && !strings.HasSuffix(n, ".lock") {
			env = append(env, "WAYLAND_DISPLAY="+n)
			break
		}
	}
	for _, xa := range []string{runtimeDir + "/gdm/Xauthority", home + "/.Xauthority"} {
		if exists(xa) {
			env = append(env, "XAUTHORITY="+xa)
			break
		}
	}
	return env
}
