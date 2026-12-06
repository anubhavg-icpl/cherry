// Command cherry is the Cherry host: one process that runs
//
//	:8000            guest API (internal/guestapi), reachable by the VM over cherry0
//	:8080            transparent MITM proxy (internal/capture), fed by the `cherry firewall` redirect
//	127.0.0.1:5006   analyst web UI (internal/web), loopback only
//
// and wires them to libvirt (internal/vm), the session log (internal/session),
// enrichment (internal/analysis) and the local LLM (internal/ai).
//
// Run it from the repo root (or pass -root): db/, disks/, config/ and bin/
// are data that ships with the checkout.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/pkg/browser"

	"github.com/anubhavg-icpl/cherry/internal/ai"
	"github.com/anubhavg-icpl/cherry/internal/analysis"
	"github.com/anubhavg-icpl/cherry/internal/capa"
	"github.com/anubhavg-icpl/cherry/internal/capture"
	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/firewall"
	"github.com/anubhavg-icpl/cherry/internal/guestapi"
	"github.com/anubhavg-icpl/cherry/internal/ids"
	"github.com/anubhavg-icpl/cherry/internal/malcfg"
	"github.com/anubhavg-icpl/cherry/internal/netguard"
	"github.com/anubhavg-icpl/cherry/internal/pcap"
	"github.com/anubhavg-icpl/cherry/internal/session"
	"github.com/anubhavg-icpl/cherry/internal/vm"
	"github.com/anubhavg-icpl/cherry/internal/web"
	"github.com/anubhavg-icpl/cherry/internal/yarascan"
)

func main() {
	// `cherry firewall ...` (run with sudo) programs the nftables isolation for
	// the guest bridge; everything else starts the host.
	if len(os.Args) > 1 && os.Args[1] == "firewall" {
		if err := firewall.Run(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	root := flag.String("root", ".", "repo root holding db/, disks/, config/ and bin/")
	flag.Parse()
	if err := run(*root); err != nil {
		log.Fatal(err)
	}
}

func run(root string) error {
	cfg, err := config.Load(root)
	if err != nil {
		return err
	}
	_, remote, _ := remoteFromEnv(getenv) // its errors are reported by connectVMs
	warnings, err := checkRequirements(cfg, exec.LookPath, remote)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		log.Print("warning: ", w)
	}
	// Ctrl+C / SIGTERM cancel ctx and every server drains; the Python handler
	// had the wrong signature and hung joining a blocked server thread.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store := session.NewStore(cfg.SessionsDir())
	ca, err := capture.LoadOrCreateCA(cfg.CADir())
	if err != nil {
		return fmt.Errorf("MITM CA: %w", err)
	}
	machines := connectVMs(cfg, store)
	defer machines.Close()
	screen := screenFor(machines)
	enricher, err := analysis.NewEnricher(cfg.GeoDB(), cfg.Countries(), cfg.MsftCSV())
	if err != nil {
		return err
	}
	defer enricher.Close()

	guest := &guestapi.Server{
		Store: store, AgentExe: cfg.AgentExe(), AgentLinux: cfg.AgentLinux(), SampleZip: cfg.CurrentZip(), RunURL: cfg.CurrentURL(), Autorun: cfg.CurrentAutorun(),
		CACert: ca.CertDER(), InstallCommand: vm.InstallCommand, DropsDir: cfg.DropsDir, Logf: log.Printf,
	}
	// The same scanners see the guest's drops and the submitted sample's own
	// files (web/samplefiles.go), each recording into the session it names.
	// ORDER MATTERS: YARA runs before the configuration hook because it tells
	// that hook (cfgScan.Named) which family a memory dump holds; without the
	// name the hook reads only PE files. scanDrops runs its hooks in sequence.
	cfgScan := &malcfg.Scanner{Record: store.AppendTo, Logf: log.Printf}
	scan := scanDrops(yaraScanner(cfg, store, cfgScan.Named), capaQueue(ctx, store), cfgScan.Scan)
	guest.ScanDrop = scan
	// Only record while a session runs: installs and idle guests also
	// browse and resolve (Windows Update), and that noise belongs to no session.
	record := func(typ string, data []byte) error {
		if _, active := store.Current(); !active {
			return nil
		}
		_, err := store.Append(typ, data)
		return err
	}
	// One guest per session (session/guest.go): only the session's guest's
	// traffic is recorded; others on a shared guest network are relayed only.
	proxy := capture.NewProxy(ca, record)
	proxy.Records = store.Records
	dns := &capture.DNSProxy{Upstream: capture.GuestResolver(machines.GuestNets), Sink: record, Records: store.Records, Logf: log.Printf}
	fwCheck := func() error {
		return firewall.Check(firewall.StampPath, firewall.Config{Bridge: guestBridge(machines),
			GuestPort: config.GuestPort, ProxyPort: config.ProxyPort, DNSPort: config.DNSPort})
	}
	if err := fwCheck(); err != nil {
		log.Printf("WARNING: %v. Samples will not run until then.", err)
	}
	// Packet capture (#29) needs dumpcap with capture rights; without it runs
	// still work, with no PCAP (checkRequirements warns). It records on the
	// VM's own interface, not the bridge: see vm.Manager.Iface for why.
	var recordPCAP func(context.Context, string, string) error
	if exe, err := exec.LookPath("dumpcap"); err == nil {
		recordPCAP = func(ctx context.Context, osName, path string) error {
			iface, err := machines.Iface(osName)
			if err != nil {
				return fmt.Errorf("VM interface: %w", err)
			}
			// Guest: a run that named its guest captures only it (the remote
			// NIC is shared); see the pcap package for the unnamed case.
			return pcap.Recorder{Exe: exe, Iface: iface, GuestPort: config.GuestPort, HostIPs: machines.GuestNets,
				Guest: store.ExpectedGuest(), ScreenPort: screen.port}.Record(ctx, path)
		}
	}
	ui := web.New(web.Deps{
		Cfg: cfg, Store: store, VM: machines, Builder: enricher,
		AI: ai.New(cfg.LLMURL, cfg.Model), InstallCommand: vm.InstallCommand, Logf: log.Printf,
		Firewall: fwCheck, VNCAddr: screen.vncAddr, Screen: screen.dialer,
		PCAP: recordPCAP, AfterPCAP: idsPass(cfg, store), ScanFile: scan, GuestNets: machines.GuestNets,
	})
	defer ui.Close()
	// Offline runs (#34): the proxy and DNS recorder answer the guest themselves
	// while the UI's current run is offline. Set before either serves.
	proxy.Offline, dns.Offline = ui.Offline, ui.Offline

	// The guest API and the proxy accept only guest -> host connections on a
	// VM network (netguard); everything else, e.g. from the LAN, is closed.
	guestLn, err := guardedListen(config.GuestPort, machines.GuestNets)
	if err != nil {
		return fmt.Errorf("guest api listen: %w", err)
	}
	proxyLn, err := guardedListen(config.ProxyPort, machines.GuestNets)
	if err != nil {
		return fmt.Errorf("proxy listen: %w", err)
	}
	// DNS: UDP has no listener filter, so DNSProxy serves only clients
	// GuestResolver maps to a VM network; TCP is also netguarded.
	dnsUDP, err := net.ListenPacket("udp", ":"+strconv.Itoa(config.DNSPort))
	if err != nil {
		return fmt.Errorf("dns listen: %w", err)
	}
	dnsTCP, err := guardedListen(config.DNSPort, machines.GuestNets)
	if err != nil {
		return fmt.Errorf("dns listen: %w", err)
	}
	guestSrv := &http.Server{Handler: guest.Handler(), ReadHeaderTimeout: 10 * time.Second}
	uiSrv := &http.Server{Addr: cfg.UIAddr, Handler: ui, ReadHeaderTimeout: 10 * time.Second}

	errc := make(chan error, 5)
	go func() {
		if err := guestSrv.Serve(guestLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- fmt.Errorf("guest api: %w", err)
		}
	}()
	go func() { errc <- serve("ui", uiSrv) }()
	go func() { errc <- proxy.Serve(ctx, proxyLn) }()
	go func() { errc <- dns.ServeUDP(ctx, dnsUDP) }()
	go func() { errc <- dns.ServeTCP(ctx, dnsTCP) }()

	url := "http://" + cfg.UIAddr
	log.Printf("Cherry UI on %s, guest API on :%d, MITM proxy on :%d and DNS recorder on :%d (VM networks only)", url, config.GuestPort, config.ProxyPort, config.DNSPort)
	if cfg.OpenUI {
		_ = browser.OpenURL(url)
	}

	select {
	case <-ctx.Done():
		log.Print("shutting down")
	case err = <-errc:
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stop()
	_ = uiSrv.Shutdown(shutCtx)
	_ = guestSrv.Shutdown(shutCtx)
	return err
}

// connectVMs never fails: without libvirt Cherry runs with offlineVM (see
// offline.go) so sessions can still be reviewed. store is what remote guests'
// screens are resolved from (guestscreen).
func connectVMs(cfg config.Config, store *session.Store) machines {
	if r, ok, err := remoteFromEnv(getenv); ok {
		if err != nil {
			log.Fatalf("remote guests: %v", err)
		}
		log.Printf("remote guests on %s (%s), host %s: no VMs are managed", r.iface, r.net, r.hostIP)
		return r.withScreen(store)
	}
	m, err := vm.Connect(cfg)
	if err != nil {
		log.Printf("warning: libvirt (%s) not reachable: %v; VM actions are disabled, replay and the UI still work", config.LibvirtURI, err)
		return offlineVM{err}
	}
	return m
}

// guestBridge is the interface the capture firewall must face.
func guestBridge(m machines) string {
	if r, ok := m.(remoteGuests); ok {
		return r.iface
	}
	return config.Bridge
}

func guardedListen(port int, nets func() []netip.Prefix) (net.Listener, error) {
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return nil, err
	}
	return &netguard.Listener{Listener: ln, Nets: nets, Logf: log.Printf}, nil
}

func serve(name string, s *http.Server) error {
	if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// scanDrops runs every configured scanner on a newly stored file: a guest
// drop or one of the submitted sample's files. They run one after the other,
// in the order given: a later scanner may depend on an earlier one's result
// (the configuration hook reads what YARA named, see run).
func scanDrops(scanners ...func(id, path, sum string)) func(id, path, sum string) {
	var on []func(id, path, sum string)
	for _, s := range scanners {
		if s != nil {
			on = append(on, s)
		}
	}
	if len(on) == 0 {
		return nil
	}
	return func(id, path, sum string) {
		for _, s := range on {
			s(id, path, sum)
		}
	}
}

// capaQueue returns the drop hook that queues dropped PE/ELF files for
// Mandiant's capa (#33), recording each result as a "capa" event in the
// session it names; nil when capa is not on PATH.
func capaQueue(ctx context.Context, store *session.Store) func(id, path, sum string) {
	exe, err := exec.LookPath("capa")
	if err != nil {
		log.Printf("warning: capa not on PATH: dropped executables are not analysed for capabilities")
		return nil
	}
	q := capa.NewQueue(ctx, capa.Runner{Exe: exe}, 64, func(id, sum string, caps []capa.Capability) {
		log.Printf("capa: %s: %d capabilities", sum, len(caps))
		if len(caps) == 0 {
			return
		}
		b, _ := json.Marshal(struct {
			SHA256       string
			Capabilities []capa.Capability
		}{sum, caps})
		if err := store.AppendTo(id, "capa", b); err != nil {
			log.Printf("capa: record %s: %v", sum, err)
		}
	}, log.Printf)
	return func(id, path, sum string) {
		q.Enqueue(id, path, sum)
	}
}

// yaraScanner compiles the analyst's rules (config.YaraDir) with YARA-X's
// `yr` and returns the drop hook that records matches as "yara" events
// (#31) and passes the names YARA gave the file to named (the malware
// configuration hook, #39); nil when yr or rules are missing (logged, runs
// work without).
func yaraScanner(cfg config.Config, store *session.Store, named func(id, sum string, names []string)) func(id, path, sum string) {
	exe, err := exec.LookPath("yr")
	if err != nil {
		log.Printf("warning: yr (YARA-X) not on PATH: dropped files are not scanned with YARA")
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	n, err := yarascan.Compile(ctx, exe, cfg.YaraDir(), cfg.YaraCompiled())
	switch {
	case err != nil:
		log.Printf("warning: YARA rules in %s did not compile: %v", cfg.YaraDir(), err)
		return nil
	case n == 0:
		log.Printf("YARA: no rules in %s; put .yar files there to scan dropped files", cfg.YaraDir())
		return nil
	}
	log.Printf("YARA: %d rule files compiled from %s", n, cfg.YaraDir())
	sc := yarascan.Scanner{Exe: exe, Compiled: cfg.YaraCompiled()}
	return func(id, path, sum string) {
		ms, err := sc.Scan(context.Background(), path)
		if err != nil {
			log.Printf("yara: %s: %v", sum, err)
			return
		}
		recordYara(store.AppendTo, named, id, sum, ms)
	}
}

// recordYara records a file's matches as a "yara" event and tells the
// configuration hook what YARA called it. The event goes first, so a card
// never gets a configuration before the match that explains the scan.
func recordYara(appendTo func(id, typ string, data []byte) error, named func(id, sum string, names []string), id, sum string, ms []yarascan.Match) {
	if len(ms) == 0 {
		return
	}
	b, _ := json.Marshal(struct {
		SHA256  string
		Matches []yarascan.Match
	}{sum, ms})
	if err := appendTo(id, "yara", b); err != nil {
		log.Printf("yara: record %s: %v", sum, err)
	}
	if named != nil {
		named(id, sum, familyNames(ms))
	}
}

// familyNames is what YARA called a file, for malcfg to decide which
// family's extractor applies: each match's family (CAPE's cape_type) and its
// rule name, without repeats.
func familyNames(ms []yarascan.Match) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range ms {
		for _, n := range []string{m.Family, m.Rule} {
			if n != "" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

// idsPass joins the analyst's Suricata rules (config.SuricataDir) and
// returns the post-run hook that replays a finished capture through
// Suricata and records its alerts as one "ids" event (#30); nil when
// suricata or rules are missing (logged, runs work without).
func idsPass(cfg config.Config, store *session.Store) func(context.Context, string, string) {
	exe, err := exec.LookPath("suricata")
	if err != nil {
		log.Printf("warning: suricata not on PATH: captures are not checked with IDS rules")
		return nil
	}
	n, err := ids.Prepare(cfg.SuricataDir(), cfg.SuricataRules())
	switch {
	case err != nil:
		log.Printf("warning: Suricata rules in %s: %v", cfg.SuricataDir(), err)
		return nil
	case n == 0:
		log.Printf("Suricata: no rules in %s; put .rules files there (e.g. Emerging Threats Open) to check captures", cfg.SuricataDir())
		return nil
	}
	log.Printf("Suricata: %d rule files from %s", n, cfg.SuricataDir())
	r := ids.Runner{Exe: exe, Rules: cfg.SuricataRules()}
	return func(ctx context.Context, id, path string) {
		as, err := r.Alerts(ctx, path)
		if err != nil {
			log.Printf("suricata: session %s: %v", id, err)
			return
		}
		log.Printf("suricata: session %s: %d alerts", id, len(as))
		if len(as) == 0 {
			return
		}
		b, _ := json.Marshal(struct{ Alerts []ids.Alert }{as})
		if err := store.AppendTo(id, "ids", b); err != nil {
			log.Printf("suricata: record session %s: %v", id, err)
		}
	}
}

// checkRequirements fails fast on what Cherry cannot run without, before
// anything binds a port, and returns warnings for what only degrades it.
// qemu-img ships with qemu (already needed to run VMs); vncviewer is only the
// optional live display (screenshots come from libvirt); the agent is only
// needed when installing a guest.
// remote (remote guests) skips what only the VM layer
// needs (qemu-img, vncviewer); found missing on the first cloud lab host.
func checkRequirements(cfg config.Config, lookPath func(string) (string, error), remote bool) (warnings []string, err error) {
	if _, err := lookPath("qemu-img"); err != nil && !remote {
		return nil, fmt.Errorf("missing required command \"qemu-img\" on PATH (install qemu)")
	}
	if _, err := lookPath("vncviewer"); err != nil && !remote {
		warnings = append(warnings, "vncviewer not on PATH: no live VM window (screenshots still work)")
	}
	if _, err := lookPath("dumpcap"); err != nil {
		warnings = append(warnings, "dumpcap not on PATH: runs get no packet capture (install wireshark-cli, or wireshark-common on Debian, and join the wireshark group)")
	}
	for _, a := range []string{cfg.AgentExe(), cfg.AgentLinux()} {
		if _, err := os.Stat(a); err != nil {
			warnings = append(warnings, "guest agent not built ("+a+"): run `just build` before installing a guest")
		}
	}
	for _, f := range []string{cfg.GeoDB(), cfg.Countries(), cfg.MsftCSV()} {
		if _, err := os.Stat(f); err != nil {
			return nil, fmt.Errorf("missing required file: %w", err)
		}
	}
	return warnings, nil
}
