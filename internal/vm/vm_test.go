// Tests run against a fake backend; no libvirtd or qemu-img is needed.
package vm

import (
	"bytes"
	"errors"
	"image/png"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anubhavg-icpl/cherry/internal/config"
)

type fake struct {
	domains   map[string]bool // name -> active
	onDefine  func(xml string)
	networks  map[string]string
	netXML    []string
	snapshots []string
	reverts   []string
	destroys  int
	shotMime  string
	shotData  []byte
	xml       map[string]string // domain name -> its defined XML
	filters   map[string]string // nwfilter name -> XML (#34)
}

func newFake() *fake {
	return &fake{domains: map[string]bool{}, networks: map[string]string{}, xml: map[string]string{}, filters: map[string]string{}}
}

func (f *fake) domainState(n string) (bool, bool, error) { a, ok := f.domains[n]; return ok, a, nil }
func (f *fake) defineDomain(x string) error {
	if f.onDefine != nil {
		f.onDefine(x)
	}
	f.domains[between(x, "<name>", "</name>")] = false
	f.xml[between(x, "<name>", "</name>")] = x
	return nil
}
func (f *fake) defineFilter(n, x string) error {
	f.filters[n] = x
	return nil
}
func (f *fake) domainXML(n string) (string, error) { return f.xml[n], nil }
func (f *fake) startDomain(n string) error {
	if _, ok := f.domains[n]; !ok {
		return errors.New("no domain")
	}
	f.domains[n] = true
	return nil
}
func (f *fake) destroyDomain(n string) error { f.destroys++; f.domains[n] = false; return nil }
func (f *fake) createSnapshot(d, x string) error {
	f.snapshots = append(f.snapshots, x)
	return nil
}
func (f *fake) revertSnapshot(d, s string) error {
	if _, ok := f.networks["win10_network"]; !ok {
		return errors.New("revert needs network")
	}
	f.reverts = append(f.reverts, s)
	return nil
}
func (f *fake) networkExists(n string) (bool, error) { _, ok := f.networks[n]; return ok, nil }
func (f *fake) createNetwork(x string) error {
	f.networks[between(x, "<name>", "</name>")] = x
	f.netXML = append(f.netXML, x)
	return nil
}
func (f *fake) screenshot(string) (string, []byte, error) { return f.shotMime, f.shotData, nil }
func (f *fake) close() error                              { return nil }

func between(s, a, b string) string {
	i := strings.Index(s, a) + len(a)
	return s[i : i+strings.Index(s[i:], b)]
}

func setup(t *testing.T) (*Manager, *fake, config.Config) {
	t.Helper()
	createDisk = func(path, size string) error { return os.WriteFile(path, nil, 0o644) }
	cfg := config.Config{Root: t.TempDir()}
	f := newFake()
	m, err := newManager(cfg, f)
	if err != nil {
		t.Fatal(err)
	}
	return m, f, cfg
}

func iso(t *testing.T, cfg config.Config) string {
	p := filepath.Join(cfg.Root, "x.iso")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRejectsUnknownOS(t *testing.T) {
	m, _, cfg := setup(t)
	for name, err := range map[string]error{
		"setup":   func() error { _, e := m.Setup("../etc", iso(t, cfg), ""); return e }(),
		"run":     m.Run("win7", false),
		"stop":    m.Stop(""),
		"install": m.InstallRun("linux"),
		"finish":  m.FinishInstall("win12"),
	} {
		if err == nil {
			t.Errorf("%s accepted an unknown OS", name)
		}
	}
	if _, err := m.Screenshot("x"); err == nil {
		t.Error("screenshot accepted unknown OS")
	}
}

func TestSetupRefusesExistingDisk(t *testing.T) {
	m, f, cfg := setup(t)
	disk := filepath.Join(cfg.DisksDir(), "win10.qcow2")
	os.MkdirAll(cfg.DisksDir(), 0o755)
	os.WriteFile(disk, []byte("precious install"), 0o644)
	if _, err := m.Setup("win10", iso(t, cfg), "192.168.222.1"); err == nil {
		t.Fatal("expected error")
	}
	if b, _ := os.ReadFile(disk); string(b) != "precious install" {
		t.Error("existing disk was modified")
	}
	if len(f.domains) != 0 || len(f.networks) != 0 {
		t.Error("libvirt touched despite refusal")
	}
}

func TestNetConfigKeepsMACsAcrossReload(t *testing.T) {
	m, _, cfg := setup(t)
	if _, err := m.Setup("win10", iso(t, cfg), "192.168.222.1"); err != nil {
		t.Fatal(err)
	}
	mac := m.net.MAC["win10"]
	if mac == "" {
		t.Fatal("no MAC generated")
	}
	m2, err := newManager(cfg, newFake())
	if err != nil {
		t.Fatal(err)
	}
	if m2.net.MAC["win10"] != mac || m2.HostIP("win10") != "192.168.222.1" {
		t.Errorf("reload lost data: ip=%q mac=%q want %q", m2.HostIP("win10"), m2.net.MAC["win10"], mac)
	}
	raw, _ := os.ReadFile(cfg.NetConfig())
	if !strings.HasPrefix(string(raw), `[{"win10":"192.168.222.1"},{"win10":"`) {
		t.Errorf("net.json shape changed: %s", raw)
	}
}

func TestEnsureNetworkRecreatesMissingTransientNetwork(t *testing.T) {
	m, f, cfg := setup(t)
	if _, err := m.Setup("win10", iso(t, cfg), "192.168.222.1"); err != nil {
		t.Fatal(err)
	}
	mac := m.net.MAC["win10"]
	// Simulate reboot: new libvirtd has no transient network, net.json remains.
	f.networks = map[string]string{}
	m2, _ := newManager(cfg, f)
	if err := m2.InstallRun("win10"); err != nil {
		t.Fatalf("InstallRun after reboot: %v", err)
	}
	x := f.networks["win10_network"]
	if !strings.Contains(x, mac) || !strings.Contains(x, "192.168.222.1") {
		t.Errorf("recreated network lost saved IP/MAC:\n%s", x)
	}
}

func TestRunEnsuresNetworkBeforeRevert(t *testing.T) {
	m, f, cfg := setup(t)
	if _, err := m.Setup("win10", iso(t, cfg), ""); err != nil {
		t.Fatal(err)
	}
	f.networks = map[string]string{}
	f.domains["win10_cherry"] = false
	if err := m.Run("win10", false); err != nil {
		t.Fatal(err)
	}
	if len(f.reverts) != 1 || f.reverts[0] != "win10_cherry_clean" || !f.domains["win10_cherry"] {
		t.Errorf("reverts=%v domains=%v", f.reverts, f.domains)
	}
}

func TestFinishInstallUsesInternalSnapshot(t *testing.T) {
	m, f, _ := setup(t)
	if err := m.FinishInstall("win11"); err != nil {
		t.Fatal(err)
	}
	want := "<domainsnapshot><name>win11_cherry_clean</name></domainsnapshot>"
	if len(f.snapshots) != 1 || f.snapshots[0] != want {
		t.Errorf("got %v", f.snapshots)
	}
}

func TestStopToleratesAlreadyOff(t *testing.T) {
	m, f, cfg := setup(t)
	if _, err := m.Setup("win10", iso(t, cfg), ""); err != nil {
		t.Fatal(err)
	}
	f.domains["win10_cherry"] = false
	if err := m.Stop("win10"); err != nil || f.destroys != 0 {
		t.Errorf("err=%v destroys=%d", err, f.destroys)
	}
	f.domains["win10_cherry"] = true
	if err := m.Stop("win10"); err != nil || f.destroys != 1 {
		t.Errorf("err=%v destroys=%d", err, f.destroys)
	}
}

func TestDHCPRangeFor192_168_222_1(t *testing.T) {
	mask, start, end, err := dhcpRange("192.168.222.1")
	if err != nil || mask != "255.255.255.0" || start != "192.168.222.2" || end != "192.168.222.254" {
		t.Errorf("%q %q %q %v", mask, start, end, err)
	}
	if _, _, _, err := dhcpRange("not-an-ip"); err == nil {
		t.Error("accepted garbage")
	}
}

func TestDomainXMLHasFixedVNCPortAndBridgeNetwork(t *testing.T) {
	x, err := domainXML(domainSpec{Name: "win10_cherry", Disk: "/d/win10.qcow2", ISO: "/i/a&b.iso", Network: "win10_network", MemoryMB: 4096, VCPUs: 2})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"port='5901'", "autoport='no'", "listen='127.0.0.1'", "<source network='win10_network'/>",
		"model type='e1000e'", "<hidden state='on'/>", "mode='host-passthrough'",
		"machine='q35'", "/i/a&amp;b.iso",
	} {
		if !strings.Contains(x, want) {
			t.Errorf("domain XML missing %s", want)
		}
	}
	n, err := networkXML("win10_network", "192.168.222.1", "52:54:00:01:02:03")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"bridge name='cherry0'", "forward mode='nat'", "range start='192.168.222.2' end='192.168.222.254'", "52:54:00:01:02:03"} {
		if !strings.Contains(n, want) {
			t.Errorf("network XML missing %s", want)
		}
	}
}

func TestScreenshotPPMToPNG(t *testing.T) {
	m, f, _ := setup(t)
	f.shotMime = "image/x-portable-pixmap"
	f.shotData = append([]byte("P6\n# qemu\n2 1\n255\n"), 255, 0, 0, 0, 0, 255)
	out, err := m.Screenshot("win10")
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	r, _, b, _ := img.At(1, 0).RGBA()
	if img.Bounds().Dx() != 2 || r != 0 || b != 0xffff {
		t.Errorf("bad decode: bounds=%v r=%d b=%d", img.Bounds(), r, b)
	}
	f.shotData = []byte("P6\n2 1\n255\n\x00")
	if _, err := m.Screenshot("win10"); err == nil {
		t.Error("truncated PPM accepted")
	}
}

func TestInstallCommandUsesHostIP(t *testing.T) {
	c := InstallCommand("win10", "10.0.0.1")
	if !strings.Contains(c, "http://10.0.0.1:8000/agent.exe") || !strings.Contains(c, "install -host 10.0.0.1") || strings.Contains(c, "localhost") {
		t.Error(c)
	}
}

// A Linux guest must get the Linux agent, run through sudo (so SUDO_USER
// names the analyst), with a wget fallback for Debian's curl-less install.
func TestLinuxInstallCommandFetchesTheLinuxAgentWithSudo(t *testing.T) {
	c := InstallCommand("linux-rpm", "10.0.0.1")
	for _, want := range []string{"curl -fsSo $f http://10.0.0.1:8000/agent-linux", "|| wget -qO $f http://10.0.0.1:8000/agent-linux", "chmod +x $f", "sudo $f install -host 10.0.0.1"} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q in %s", want, c)
		}
	}
	if strings.Contains(c, ".exe") {
		t.Error(c)
	}
}

// Linux guests keep the RTC in UTC and get their own disk size; the Windows
// localtime clock would skew every guest timestamp by the host's offset.
func TestLinuxGuestGetsUTCClockAndItsDiskSize(t *testing.T) {
	cfg := config.Config{Root: t.TempDir()}
	f := newFake()
	m, _ := newManager(cfg, f)
	var size string
	old := createDisk
	createDisk = func(path, s string) error { size = s; return os.WriteFile(path, nil, 0o644) }
	defer func() { createDisk = old }()
	var xml string
	f.onDefine = func(x string) { xml = x }
	msg, err := m.Setup("linux-deb", iso(t, cfg), "192.168.223.1")
	if err != nil {
		t.Fatal(err)
	}
	if size != "30G" || !strings.Contains(xml, "<clock offset='utc'/>") || !strings.Contains(xml, "<name>linux-deb_cherry</name>") {
		t.Errorf("size=%s xml clock/name wrong:\n%s", size, xml)
	}
	if !strings.Contains(msg, "sudo") || !strings.Contains(msg, "systemd service") {
		t.Errorf("setup message is not the Linux one:\n%s", msg)
	}
	if _, err := m.Setup("win10", iso(t, cfg), "192.168.222.1"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(xml, "<clock offset='localtime'/>") {
		t.Error("Windows lost the localtime clock")
	}
}

// netguard compares the connection's local address with Prefix.Addr(), so the
// prefix must carry the host address unmasked; a masked 192.168.222.0/24 would
// refuse every guest.
func TestGuestNetsCarryTheHostAddressUnmasked(t *testing.T) {
	cfg := config.Config{Root: t.TempDir()}
	os.MkdirAll(filepath.Dir(cfg.NetConfig()), 0o755)
	os.WriteFile(cfg.NetConfig(), []byte(`[{"win10":"192.168.222.1","win11":"not-an-ip"},{}]`), 0o644)
	m, err := newManager(cfg, newFake())
	if err != nil {
		t.Fatal(err)
	}
	got := m.GuestNets()
	if len(got) != 1 || got[0] != netip.MustParsePrefix("192.168.222.1/24") {
		t.Fatalf("GuestNets = %v, want [192.168.222.1/24]", got)
	}
}

// #34: an offline run walls the VM in before the revert (only the host and
// DHCP, everything else dropped, IPv6 too); the next online run opens it.
func TestOfflineRunWallsTheVMInToTheHost(t *testing.T) {
	m, f, cfg := setup(t)
	if _, err := m.Setup("win10", iso(t, cfg), "192.168.222.1"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.xml["win10_cherry"], "<filterref filter='win10_cherry_filter'/>") {
		t.Fatalf("new VM's interface has no filter:\n%s", f.xml["win10_cherry"])
	}
	if err := m.Run("win10", true); err != nil {
		t.Fatal(err)
	}
	x := f.filters["win10_cherry_filter"]
	for _, want := range []string{"<all dstipaddr='192.168.222.1'/>", "action='accept' direction='out' priority='100'",
		"<udp dstportstart='67' dstportend='68'/>", "action='drop' direction='out' priority='500'><all/>", "<all-ipv6/>"} {
		if !strings.Contains(x, want) {
			t.Errorf("offline filter lacks %q:\n%s", want, x)
		}
	}
	if !f.domains["win10_cherry"] {
		t.Error("offline run did not start the VM")
	}
	if err := m.Run("win10", false); err != nil {
		t.Fatal(err)
	}
	if x := f.filters["win10_cherry_filter"]; strings.Contains(x, "<rule") {
		t.Errorf("online run kept rules:\n%s", x)
	}
}

// A VM whose snapshot predates the filter cannot be walled in: an offline
// run is refused and the VM left off, never run with internet access.
func TestOfflineRunRefusesAVMWithoutTheFilter(t *testing.T) {
	m, f, cfg := setup(t)
	if _, err := m.Setup("win10", iso(t, cfg), ""); err != nil {
		t.Fatal(err)
	}
	f.xml["win10_cherry"] = strings.Replace(f.xml["win10_cherry"], "<filterref filter='win10_cherry_filter'/>", "", 1)
	f.domains["win10_cherry"] = true // the revert to a running snapshot started it
	err := m.Run("win10", true)
	if err == nil || !strings.Contains(err.Error(), "recreate it") {
		t.Fatalf("err = %v", err)
	}
	if f.domains["win10_cherry"] {
		t.Error("an old VM was left running after refusing an offline run")
	}
}

// #30: capture follows the running VM's own interface, read from its live
// definition; a VM without one (stopped) is an error, not the bridge.
func TestIfaceIsTheRunningVMsTap(t *testing.T) {
	m, f, _ := setup(t)
	f.xml[vmName("ubuntu")] = `<domain type='kvm'><name>x</name><devices><disk/><interface type='network'><source network='ubuntu_net'/><target dev='vnet7'/><filterref filter='f'/></interface></devices></domain>`
	if got, err := m.Iface("ubuntu"); got != "vnet7" || err != nil {
		t.Fatalf("%q %v", got, err)
	}
	f.xml[vmName("ubuntu")] = `<domain><devices><interface type='network'><source network='ubuntu_net'/></interface></devices></domain>`
	if got, err := m.Iface("ubuntu"); err == nil {
		t.Fatalf("stopped VM: %q", got)
	}
}
