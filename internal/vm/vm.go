// Package vm drives the sandbox VMs (Windows and Linux guests) through libvirt.
//
// Invariants:
//   - osName is a guestos name and nothing else; it is validated at the top
//     of every public method because it becomes file, domain and network
//     names.
//   - Every libvirt/qemu-img error is returned, never printed and dropped.
//   - The libvirt network is TRANSIENT (NetworkCreateXML) and vanishes on
//     reboot; config/net.json (IP+MAC) is the durable record and
//     ensureNetwork rebuilds from it.
//   - One mutex serialises all operations: net.json and libvirt state are
//     read-modify-write.
//   - No fallback to the old Python implementation exists or is wanted.
package vm

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/guestos"
)

const (
	memoryMB = 4096
	vcpus    = 2
	// DefaultIP is the bridge IP used when the caller supplies none.
	DefaultIP = "192.168.222.1"
)

type Manager struct {
	cfg config.Config
	b   backend

	mu            sync.Mutex
	net           netConfig
	viewerRunning bool
}

// Connect dials the local libvirtd socket and loads config/net.json.
func Connect(cfg config.Config) (*Manager, error) {
	b, err := dialLibvirt()
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", config.LibvirtURI, err)
	}
	m, err := newManager(cfg, b)
	if err != nil {
		_ = b.close()
		return nil, err
	}
	return m, nil
}

func newManager(cfg config.Config, b backend) (*Manager, error) {
	nc, err := loadNetConfig(cfg.NetConfig())
	if err != nil {
		return nil, err
	}
	return &Manager{cfg: cfg, b: b, net: nc}, nil
}

func (m *Manager) Close() error { return m.b.close() }

func checkOS(osName string) error {
	if _, ok := guestos.Lookup(osName); !ok {
		return fmt.Errorf("unsupported OS %q (want one of %s)", osName, guestos.Names())
	}
	return nil
}

func vmName(osName string) string     { return osName + "_cherry" }
func netName(osName string) string    { return osName + "_network" }
func snapName(osName string) string   { return vmName(osName) + "_clean" }
func filterName(osName string) string { return vmName(osName) + "_filter" } // nwfilter (#34)

func (m *Manager) diskPath(osName string) string {
	return filepath.Join(m.cfg.DisksDir(), osName+".qcow2")
}

// createDisk is a var so tests do not need qemu-img installed.
var createDisk = func(path, size string) error {
	out, err := exec.Command("qemu-img", "create", "-f", "qcow2", path, size).CombinedOutput()
	if err != nil {
		return fmt.Errorf("qemu-img create: %w: %s", err, out)
	}
	return nil
}

// HostIP returns the bridge IP recorded for osName, or "".
func (m *Manager) HostIP(osName string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.net.IP[osName]
}

// GuestNets returns, for every configured VM network, the host's address on
// it with the network's /24 (unmasked: 192.168.222.1/24). netguard uses it to
// accept only guest -> host connections on the guest API and proxy ports.
func (m *Manager) GuestNets() []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []netip.Prefix
	for _, ip := range m.net.IP {
		if a, err := netip.ParseAddr(ip); err == nil && a.Is4() {
			out = append(out, netip.PrefixFrom(a, 24)) // dhcpRange: always a /24
		}
	}
	return out
}

// ensureNetwork makes sure the libvirt network exists. When it is missing it
// is (re)created from the saved IP+MAC; ip is used (and saved) only if given,
// which lets Setup change the address of a network that is not currently up.
// Caller holds m.mu.
func (m *Manager) ensureNetwork(osName, ip string) error {
	name := netName(osName)
	up, err := m.b.networkExists(name)
	if err != nil {
		return err
	}
	if up {
		return nil
	}
	if ip == "" {
		ip = m.net.IP[osName]
	}
	if ip == "" {
		return fmt.Errorf("no IP recorded for %s and none given", osName)
	}
	if a, perr := netip.ParseAddr(ip); perr != nil || !a.Is4() {
		return fmt.Errorf("invalid IPv4 address %q", ip)
	}
	mac := m.net.MAC[osName]
	if mac == "" {
		if mac, err = randomMAC(); err != nil {
			return err
		}
	}
	x, err := networkXML(name, ip, mac)
	if err != nil {
		return err
	}
	// Persist before creating: if creation fails the next attempt reuses the
	// same MAC instead of inventing another.
	m.net.IP[osName], m.net.MAC[osName] = ip, mac
	if err := m.net.save(m.cfg.NetConfig()); err != nil {
		return err
	}
	return m.b.createNetwork(x)
}

// Setup creates the disk, network and domain, starts the VM to boot the ISO
// and returns the manual-install instructions for the analyst.
func (m *Manager) Setup(osName, iso, hostIP string) (string, error) {
	if err := checkOS(osName); err != nil {
		return "", err
	}
	if hostIP == "" {
		hostIP = DefaultIP
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	disk := m.diskPath(osName)
	// The Python version re-ran qemu-img over an existing install and wiped it.
	if _, err := os.Stat(disk); err == nil {
		return "", fmt.Errorf("disk %s already exists; refusing to overwrite it (delete it first to reinstall)", disk)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if _, err := os.Stat(iso); err != nil {
		return "", fmt.Errorf("ISO: %w", err)
	}
	if err := m.ensureNetwork(osName, hostIP); err != nil {
		return "", err
	}
	if err := os.MkdirAll(m.cfg.DisksDir(), 0o755); err != nil {
		return "", err
	}
	gos, _ := guestos.Lookup(osName) // checked above
	if err := createDisk(disk, gos.DiskSize); err != nil {
		return "", err
	}
	// Windows keeps its RTC in local time, Linux in UTC; the wrong one skews
	// every timestamp in the guest by the host's offset.
	clock := "localtime"
	if gos.Family == guestos.Linux {
		clock = "utc"
	}
	x, err := domainXML(domainSpec{
		Name: vmName(osName), Disk: disk, ISO: iso, Network: netName(osName), Filter: filterName(osName),
		MemoryMB: memoryMB, VCPUs: vcpus, Clock: clock,
	})
	if err == nil {
		err = m.defineFilter(osName, false) // the domain cannot start without the filter it names
	}
	if err == nil {
		err = m.b.defineDomain(x)
	}
	if err == nil {
		err = m.b.startDomain(vmName(osName))
	}
	if err != nil {
		_ = os.Remove(disk) // otherwise the next Setup is blocked by our own half-made disk
		return "", err
	}
	ip := m.net.IP[osName]
	where, what := `open "Command Prompt" as administrator`, "a Windows service"
	if gos.Family == guestos.Linux {
		where, what = "open a terminal as a user who can sudo", "a systemd service"
	}
	return fmt.Sprintf(`Now, you need to install the OS manually.
After the installation is complete, %s and run:
%s

(To copy the command inside the VM, open: http://%s:%d/install)
It downloads the Cherry guest agent from the host and installs it as %s.
`, where, InstallCommand(osName, ip), ip, config.GuestPort, what), nil
}

// startIfInactive requires the domain to be defined. Caller holds m.mu.
func (m *Manager) startIfInactive(osName string) error {
	exists, active, err := m.b.domainState(vmName(osName))
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("VM %s is not defined; run setup first", vmName(osName))
	}
	if active {
		return nil
	}
	return m.b.startDomain(vmName(osName))
}

// InstallRun starts the (not yet snapshotted) VM so the analyst can finish the
// OS install; it never reverts.
func (m *Manager) InstallRun(osName string) error {
	if err := checkOS(osName); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureNetwork(osName, ""); err != nil {
		return err
	}
	return m.startIfInactive(osName)
}

// FinishInstall snapshots the running, freshly installed VM as the clean baseline.
func (m *Manager) FinishInstall(osName string) error {
	if err := checkOS(osName); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// GUARD: INTERNAL snapshot on purpose. The Python code asked for an
	// external one with a doubled/absolute overlay path, so it never worked.
	// Internal snapshots store disk + RAM inside the qcow2 itself: no extra
	// files to path correctly, and revert works. Do not add <disk>/<memory>
	// elements here; they turn it back into an external snapshot.
	x := fmt.Sprintf("<domainsnapshot><name>%s</name></domainsnapshot>", snapName(osName))
	return m.b.createSnapshot(vmName(osName), x)
}

// defineFilter sets the VM's nwfilter for an online or offline run. Caller
// holds m.mu; the network (and so the host IP) must exist.
func (m *Manager) defineFilter(osName string, offline bool) error {
	x, err := filterXML(filterName(osName), m.net.IP[osName], offline)
	if err != nil {
		return err
	}
	return m.b.defineFilter(filterName(osName), x)
}

// Run reverts to the clean snapshot and makes sure the VM is running.
// Offline (#34), the VM's filter walls it in to the host first, and a VM
// whose snapshot predates the filter is refused (and left stopped) rather
// than run with internet access.
func (m *Manager) Run(osName string, offline bool) error {
	if err := checkOS(osName); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Network first: a revert to a running-state snapshot starts the domain,
	// which fails if its network is missing (e.g. after a host reboot).
	if err := m.ensureNetwork(osName, ""); err != nil {
		return err
	}
	if err := m.defineFilter(osName, offline); err != nil {
		return fmt.Errorf("network filter: %w", err)
	}
	if err := m.b.revertSnapshot(vmName(osName), snapName(osName)); err != nil {
		return fmt.Errorf("revert to %s: %w", snapName(osName), err)
	}
	if offline {
		x, err := m.b.domainXML(vmName(osName))
		if err == nil && !strings.Contains(x, "<filterref filter='"+filterName(osName)+"'") {
			err = fmt.Errorf("VM %s was created before offline runs existed: recreate it (delete it and its disk, Create VM, install, Save snapshot) to run offline", vmName(osName))
		}
		if err != nil {
			_ = m.b.destroyDomain(vmName(osName)) // a revert to a running snapshot starts it: never leave it online
			return err
		}
	}
	return m.startIfInactive(osName)
}

// Iface names the running VM's network interface on the host (libvirt's
// <target dev='vnetN'/>, assigned at start). Packet capture uses it, not
// the bridge (#30): with br_netfilter loaded, the host's redirect to the
// proxy is applied inside the bridge, so on cherry0 a guest's request
// shows the proxy as destination while the reply comes from the real
// server, and no stream pairs up. On the VM's own interface both
// directions carry the guest's original addresses.
func (m *Manager) Iface(osName string) (string, error) {
	x, err := m.b.domainXML(vmName(osName))
	if err != nil {
		return "", err
	}
	var d struct {
		Ifaces []struct {
			Target struct {
				Dev string `xml:"dev,attr"`
			} `xml:"target"`
		} `xml:"devices>interface"`
	}
	if err := xml.Unmarshal([]byte(x), &d); err != nil {
		return "", err
	}
	for _, i := range d.Ifaces {
		if i.Target.Dev != "" {
			return i.Target.Dev, nil
		}
	}
	return "", fmt.Errorf("VM %s has no host interface (not running?)", vmName(osName))
}

// Stop hard-powers-off the VM; an already-stopped VM is not an error.
func (m *Manager) Stop(osName string) error {
	if err := checkOS(osName); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	exists, active, err := m.b.domainState(vmName(osName))
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("VM %s is not defined", vmName(osName))
	}
	if !active {
		return nil
	}
	return m.b.destroyDomain(vmName(osName))
}

// Screenshot returns the guest display as PNG.
func (m *Manager) Screenshot(osName string) ([]byte, error) {
	if err := checkOS(osName); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	mime, data, err := m.b.screenshot(vmName(osName))
	if err != nil {
		return nil, err
	}
	return toPNG(mime, data)
}

// LaunchViewer starts vncviewer without blocking. A second call while the
// viewer is still open is a no-op (the Python code also avoided duplicates).
func (m *Manager) LaunchViewer() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.viewerRunning {
		return nil
	}
	cmd := exec.Command("vncviewer", fmt.Sprintf("localhost:%d", config.VNCPort))
	if err := cmd.Start(); err != nil {
		return err
	}
	m.viewerRunning = true
	go func() {
		_ = cmd.Wait() // reap so the viewer never lingers as a zombie
		m.mu.Lock()
		m.viewerRunning = false
		m.mu.Unlock()
	}()
	return nil
}

// InstallCommand is the bootstrap the analyst types into the fresh guest. It
// fetches the Go agent from the guest API and runs its installer.
//   - Windows: an elevated cmd.exe; uses only curl.exe (Windows 10 1803+), so
//     no script runtime. %PUBLIC% (C:\Users\Public) is writable by every account.
//   - Linux: any POSIX shell; curl with a wget fallback because Debian's
//     default install ships wget but not curl. sudo, not a root shell, so
//     SUDO_USER names the analyst whose Desktop receives samples.
//
// Unknown names get the Windows command (the guest API's /install has no OS).
func InstallCommand(osName, hostIP string) string {
	base := fmt.Sprintf("http://%s:%d", hostIP, config.GuestPort)
	if o, _ := guestos.Lookup(osName); o.Family == guestos.Linux {
		return `f=/tmp/cherry-agent; (curl -fsSo $f ` + base + `/agent-linux || wget -qO $f ` + base +
			`/agent-linux) && chmod +x $f && sudo $f install -host ` + hostIP
	}
	return `curl.exe -fsSo "%PUBLIC%\cherry-agent.exe" ` + base + `/agent.exe && "%PUBLIC%\cherry-agent.exe" install -host ` + hostIP
}
