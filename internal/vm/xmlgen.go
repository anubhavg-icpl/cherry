// Domain and network XML for libvirt, rendered from text/template.
//
// Invariants (wire contract with internal/firewall / the VNC viewer, see config):
//   - VNC is pinned to config.VNCPort with autoport off; LaunchViewer and the
//     web VNC bridge (#15) both assume it. It listens on 127.0.0.1 only: it
//     has no password, so on 0.0.0.0 anyone on the LAN could watch and
//     drive the sandbox. Remote analysts use the Cherry UI's Screen tab.
//   - Networks attach to config.Bridge and are NAT; the DHCP pool is
//     .2 .. broadcast-1 so the host keeps .1 (or whatever IP was chosen).
//   - Every interpolated string goes through esc: ISO paths are user input.
//   - The interface references the VM's own nwfilter (filterName). Run
//     redefines that filter each run: empty (allow all) online, walled in to
//     the host offline (#34). It must be in the domain XML when the clean
//     snapshot is taken, since a revert restores the XML from the snapshot:
//     VMs created before #34 cannot run offline until recreated.
//   - machine='q35' is the unversioned alias ON PURPOSE: libvirt resolves it
//     to the installed QEMU's newest pc-q35-X.Y when the domain is defined
//     and stores that, so a VM keeps one machine type for life (its internal
//     snapshot's RAM state needs it). A pinned version (it was pc-q35-6.2)
//     is deprecated and then removed by newer QEMUs, failing Create VM.
package vm

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"net/netip"
	"strings"
	"text/template"

	"github.com/anubhavg-icpl/cherry/internal/config"
)

var funcs = template.FuncMap{"esc": func(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // strings.Builder never errors
	return b.String()
}}

var domainTmpl = template.Must(template.New("domain").Funcs(funcs).Parse(`<domain type='kvm'>
  <name>{{esc .Name}}</name>
  <memory unit='MiB'>{{.MemoryMB}}</memory>
  <vcpu placement='static'>{{.VCPUs}}</vcpu>
  <os><type arch='x86_64' machine='q35'>hvm</type></os>
  <features><acpi/><apic/><vmport state='off'/></features>
  <kvm><hidden state='on'/></kvm>
  <cpu mode='host-passthrough' check='partial'>
    <model fallback='allow'/>
    <feature policy='disable' name='hypervisor'/>
  </cpu>
  <clock offset='{{.Clock}}'/>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>destroy</on_crash>
  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' discard='unmap'/>
      <source file='{{esc .Disk}}'/>
      <target dev='sda' bus='sata'/>
      <boot order='1'/>
      <address type='drive' controller='0' bus='0' target='0' unit='0'/>
    </disk>
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <source file='{{esc .ISO}}'/>
      <target dev='sdb' bus='sata'/>
      <readonly/>
      <boot order='2'/>
      <address type='drive' controller='0' bus='0' target='0' unit='1'/>
    </disk>
    <interface type='network'>
      <source network='{{esc .Network}}'/>
      <model type='e1000e'/>
      <filterref filter='{{esc .Filter}}'/>
    </interface>
    <input type='tablet' bus='usb'/>
    <graphics type='vnc' port='{{.VNCPort}}' listen='127.0.0.1' autoport='no' sharePolicy='ignore'/>
    <video><model type='virtio' vram='16384' heads='1'/></video>
    <memballoon model='virtio'/>
  </devices>
</domain>`))

var networkTmpl = template.Must(template.New("network").Funcs(funcs).Parse(`<network>
  <name>{{esc .Name}}</name>
  <forward mode='nat'><nat><port start='1024' end='8001'/></nat></forward>
  <bridge name='{{.Bridge}}' stp='on' delay='0'/>
  <mac address='{{esc .MAC}}'/>
  <ip address='{{.IP}}' netmask='{{.Netmask}}'>
    <dhcp><range start='{{.DHCPStart}}' end='{{.DHCPEnd}}'/></dhcp>
  </ip>
</network>`))

type domainSpec struct {
	Name, Disk, ISO, Network string
	Filter                   string // the interface's nwfilter (#34), filterName(os)
	Clock                    string // "localtime" (Windows) or "utc" (Linux)
	MemoryMB, VCPUs, VNCPort int
}

func domainXML(s domainSpec) (string, error) {
	s.VNCPort = config.VNCPort
	if s.Clock != "utc" {
		s.Clock = "localtime"
	}
	return render(domainTmpl, s)
}

// dhcpRange returns the /24 netmask and the pool .2 .. broadcast-1 for ip.
func dhcpRange(ip string) (netmask, start, end string, err error) {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() {
		return "", "", "", fmt.Errorf("invalid IPv4 address %q", ip)
	}
	o := a.As4()
	return "255.255.255.0", fmt.Sprintf("%d.%d.%d.2", o[0], o[1], o[2]), fmt.Sprintf("%d.%d.%d.254", o[0], o[1], o[2]), nil
}

func networkXML(name, ip, mac string) (string, error) {
	mask, start, end, err := dhcpRange(ip)
	if err != nil {
		return "", err
	}
	return render(networkTmpl, map[string]string{
		"Name": name, "IP": ip, "MAC": mac, "Bridge": config.Bridge,
		"Netmask": mask, "DHCPStart": start, "DHCPEnd": end,
	})
}

// filterXML is the VM's nwfilter (#34). Online it has no rules (libvirt
// accepts what no rule matches). Offline the guest may reach only the host
// (hostIP) and DHCP: the capture firewall redirects its DNS, HTTP and HTTPS
// to the host before the filter sees them (nat prerouting runs first), so
// Cherry answers those itself; every other packet that would leave the VM
// network is dropped, IPv6 included. Rules on 'out' are stateful, so the
// host's replies come back.
func filterXML(name, hostIP string, offline bool) (string, error) {
	if _, err := netip.ParseAddr(hostIP); err != nil {
		return "", fmt.Errorf("filter %s: host IP %q: %w", name, hostIP, err)
	}
	return render(filterTmpl, map[string]any{"Name": name, "HostIP": hostIP, "Offline": offline})
}

var filterTmpl = template.Must(template.New("filter").Funcs(funcs).Parse(`<filter name='{{esc .Name}}' chain='root'>{{if .Offline}}
  <rule action='accept' direction='out' priority='100'><all dstipaddr='{{.HostIP}}'/></rule>
  <rule action='accept' direction='out' priority='110'><udp dstportstart='67' dstportend='68'/></rule>
  <rule action='drop' direction='out' priority='500'><all/></rule>
  <rule action='drop' direction='out' priority='510'><all-ipv6/></rule>
{{end}}</filter>`))

func render(t *template.Template, data any) (string, error) {
	var b bytes.Buffer
	if err := t.Execute(&b, data); err != nil {
		return "", err
	}
	return b.String(), nil
}
