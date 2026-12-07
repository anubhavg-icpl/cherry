# Cherry — agent guide

Local malware sandbox, all Go. The host (`cmd/cherry`) drives a Windows or
Linux KVM guest through libvirt, receives process/persistence/TCP telemetry
from the guest agent (`cmd/cherry-agent`, a Windows or systemd service), decrypts guest HTTP(S) with a
host-side transparent MITM proxy, isolates the guest with nftables, and shows
everything live and as replay in a loopback web UI. No cgo, no scripts.

## Commands

| What | Command |
|---|---|
| Build the binaries | `just build` (`cherry` + `bin/cherry-agent.exe` + static `bin/cherry-agent-linux`) |
| Linux agent .deb/.rpm | `just package [version]` → `dist/` (pinned nfpm via `go run`) |
| Optional CAPEv2 YARA pack | `just yara-cape` → `rules/yara/cape/` (GPL-3.0 data, pinned commit + self-computed sha256; never commit it) |
| Run (repo root) | `./cherry` (needs libvirt socket access and `qemu-img`; `vncviewer` optional: the UI's Screen tab is the viewer) |
| Guest isolation | `sudo ./cherry firewall [-wan IF] [-net CIDR] [-remove \| -install-unit \| -remove-unit]` |
| Full gate | `just check` = `gofmt -l .` (empty), `go vet ./...`, Windows vet of the agent, `go test -race ./...` |
| Browser e2e | `just e2e` (needs Chromium/Chrome; saves step screenshots) |
| Real-VM e2e | `just e2e-vm` (QEMU/KVM + Chromium, no root; boots a pinned Debian cloud image, ~400 MB once, a few minutes) |
| Whole-system e2e | `just e2e-libvirt` (real cherry + libvirtd + `sudo cherry firewall` + internet; changes the host while it runs, cleans up) |
| CI | `.github/workflows/ci.yml` runs the gate + build on every push and PR |

## Layout

| Path | Owns |
|---|---|
| `cmd/cherry` | host wiring, signal handling, `firewall` subcommand dispatch |
| `cmd/cherry-agent` | guest CLI: `install`, `uninstall`, `run` (`-human=false` / `CHERRY_AGENT_HUMAN=0`; `-screen` or `-screen-password-file <abs path>` for remote guests' screens); hidden `human` = the simulated user, `screen` = the screen server |
| `internal/config` | every path, port and env var (`MODEL`, `OLLAMA_URL`, `CHERRY_UI_ADDR`, `CHERRY_NO_BROWSER`) |
| `internal/session` | session lifecycle + `db/sessions/<uuid>.jsonl`; the ONLY writer of session files; the session's one guest (`guest.go`); the guest's screen password, memory only (`screen.go`) |
| `internal/guestapi` | `:8000` API the agent talks to (wire contract in its doc comment); `POST /api/screen` carries a remote guest's screen password (`screen.go`) |
| `internal/agent` | guest logic; OS code only in `*_windows.go` / `*_linux.go` behind `sources.go` interfaces; file scanner `files.go` (portable) |
| `internal/guestos` | the one list of guest OS names (win10/11, linux-deb/rpm); vm, web and the UI's `#os` follow it |
| `internal/netguard` | listener filter: VM networks only on :8000 / :8080 / tcp :8053 |
| `internal/capture` | `:8080` transparent MITM proxy + root CA in `config/ca/`; `:8053` DNS recorder (`dns.go`) |
| `internal/firewall` | nftables table `inet cherry` (pure `Ruleset` + thin netlink apply); `/run` stamp + boot unit |
| `internal/vm` | libvirt (go-libvirt RPC), domain/network XML, snapshots, screenshots |
| `packaging/` | nfpm .deb/.rpm of the Linux agent + maintainer scripts (`just package`) |
| offline runs (#34) | `vm/xmlgen.go` filterXML (the VM's nwfilter), `capture/dns.go` sinkhole, `capture/proxy.go` offlineReply, switched by `web.Server.Offline` |
| `internal/analysis/attackgen` | regenerates `analysis/attack_matrix.json` (GENERATED: don't hand-edit) from MITRE's STIX, pinned by tag + SHA-256; `matrix_test.go` fails when a tagged technique leaves ATT&CK |
| `internal/capa` | capa (`capa -j`, separate process) on dropped PE/ELF via a one-worker, bounded queue; results are `capa` events via `Store.AppendTo`, static, kept out of verdict and matrix (`analysis/capa.go`) |
| `internal/agent/execwatch*.go` | Linux exec events from the kernel's process connector (root; `CONFIG_PROC_EVENTS`), sharing `procDiff` with the poller so nothing is reported twice; `intermediateExec` drops trampolines like `systemd-executor`. A child gone from /proc before `readExec` still goes out (parent from the FORK event's bounded `forkTable`, a `Note`); `Saw` matches such records by PID + parent, not name. `lineage.go`: the sample tree's fork-only children (no exec; Mirai daemonizing) and comm renames (`PROC_EVENT_COMM`), bounded; fork records match polls by `pollName`, renames bypass `Saw`. Root test: `TestRealKernelReportsAForkOnlyChildAndARename` |
| `internal/agent/filewatch*.go` | Linux close-write events (fanotify, `FAN_MARK_FILESYSTEM`; root) pushed into the same `fileScanner` (`pushed`, under its lock) as the 5 s scan, filtered by `underRoots` = the scanner's own depth/skip rule; the agent's own writes are ignored by PID. `FileRoots` ORDER matters (`sys_linux.go`): a capped scan reports deletions only in roots walked in full, so the Desktop (the sample's folder) is first |
| `internal/agent/etw*.go` | Windows ETW (#37): one NT Kernel Logger session shared by exec and file watchers (`theKernelTrace`); struct sizes are compile-time checked (64-bit only; `etw_windows_other.go` polls). Real-kernel test: `CHERRY_KERNEL_E2E=1` as root/Administrator runs `TestRealKernelReports…` (built with `go test -c`, run on throwaway cloud VMs) |
| `internal/agent/memdump*.go` | Windows and Linux process memory dumps for YARA in autorun sessions: target/region choice is pure (`memdump.go`; Linux maps plan `memdump_maps.go`), the reads in `memdump_windows.go` (Win32) / `memdump_linux.go` (`/proc/<pid>/mem`; dumps in `/var/lib/cherry-agent`, never a watched root); system dirs per OS (`memdumpSystemDirs`), `underDir` case-sensitive for `/` paths; timed rounds plus per-process early and WerFault-triggered crash dumps on one worker fed by the collectors through a non-blocking `memdumpTap`; Reason must stay one of the host's `dumpReasons` (`analysis/samplefile.go`); drop path `memory:<pid>:<image>` + a `memdump` event whose field names are a host contract (`TestMemdumpEventIsTheHostContract`) |
| `internal/agent/human*.go` | Simulated user for autorun runs (anti-sandbox "is a human there" checks, e.g. LummaC2's cursor-angle test): portable motion model, button-caption rules and lifetime in `human.go`, Win32 start (console user's token, suspended, stdin pipe = lifetime) and input in `human_windows.go`. The helper's PID is in `Agent.hidden` from before it runs until after it stops: dropped from proc/proctree/exec reports and memdump targets (`targetRule.Hidden`), like the agent's own. Glide constants are what keep 50 ms steps under 30 degrees: `TestGlideLooksHumanToALummaStyleCheck` |
| `internal/sample/autorun.go`, `internal/agent/autorun.go` | Auto-start: host picks the entry (`AutorunEntry`), `db/current.autorun` is rewritten or removed on EVERY run (never a stale start), served at GET /autorun only while a session runs; agent re-validates (`ValidEntry`) and starts it after the baselines as the home's owner |
| `cmd/cherry/remote.go` | Remote guests (`CHERRY_REMOTE_*`): no VM layer, no revert, so one fresh guest per run is the infrastructure's job; firewall `-bridge` = guest-facing NIC; their screenshots come from the guest's own screen server (`Screenshot` -> `guestscreen.GrabPNG`; `screenFor` picks libvirt's VNC or the dialer) |
| `internal/rfb` | RFB 3.7/3.8 (RFC 6143): the agent's screen server (`server.go`, Raw + DesktopSize, injected `FrameSource`/`InputSink`; `zlib.go` adds the zlib encoding the page asks for first, #45) and the host's client (`client.go`, Raw only). VNC Authentication ONLY: security type None is never offered or accepted (`rfb.go` has the DES-challenge reasoning). Hostile-guest bounds (`MaxPixels`, rect and string limits) are in the client |
| `internal/guestscreen` | the host's one door to a remote guest's screen: `Dialer` dials only (session-bound guest, `config.ScreenPort`), inside the guest nets, with the in-memory password; `Open` (the Screen tab), `GrabPNG` (replay), `Explain` (why there is no screen). Used by `web/screen.go` and `cmd/cherry/remote.go` |
| `internal/agent/screen*.go`, `console_windows.go` | The screen server for remote guests: supervision, password, report, helper protocol, password-file mode in `screen.go` (portable, tested); key/button translation in `screen_keys.go`; GDI capture + SendInput + firewall rule in `screen_windows.go` (no unit test runs it: verified by hand on Windows Server 2025 in the AWS lab, see its header); the console-user launcher shared with `human_windows.go` in `console_windows.go`. `screen_inproc.go` is for tests of other packages only |
| `internal/export` | STIX 2.1 bundle and MISP event from the analysis View (`?format=stix|misp`), hand-written JSON (no STIX lib); ids are UUIDv5 under `cherryNS`: never change it. `Collect` is also the UI IOCs tab (`web/iocs.go`) and the HTML report IOC section: never extract IOCs a second way (configuration C2 hosts come from `Card.Config`, re-validated: public addresses and strict hostnames only). `Defang` is the one defang rule |
| `internal/ids` | Suricata (`suricata -r`, separate process, GPL-2.0) over a finished run's PCAP with `rules/suricata`; one host-written `ids` event per run via `Store.AppendTo`, placed by each alert's packet time (`analysis/ids.go`) |
| `internal/yarascan` | YARA-X `yr` as a subprocess: compile `rules/yara` once, scan each new drop AND each file of the submitted sample (`web/samplefiles.go`, host-written `samplefile` events); matches become host-written `yara` events joined by SHA-256 onto file, samplefile and guest `memdump` cards (`analysis/yara.go`, `analysis/samplefile.go`); a family rule (CAPE `cape_type`) alone is malicious |
| `internal/malcfg` | malware configuration extractors (#39, Remcos only): stdlib, hostile input, everything capped, panics recovered. `Scanner` is the LAST scan hook (`cmd/cherry`): it reads each stored PE file (the sample's files and the guest's drops), and a memory dump only for a family YARA named (`Named`, so the order in `scanDrops` matters). A configuration is a host-written `malconfig` event (listed in `guestapi.hostOnly`) -> a card in the `config` lane (`analysis/malconfig.go`, scores nothing) -> C2 hosts in `export.Collect` through `Card.Config`. Format knowledge comes from PUBLISHED research only, cited by URL in each extractor's header; never read or copy GPL decoders (CAPE, RATDecoders) |
| `internal/pcap` | per-run packet capture on the VM's vnetN (never the bridge: br_netfilter rewrites there, see `vm.Manager.Iface`) via `dumpcap` (separate process, GPL-2.0: never link it); leaves out agent <-> host traffic and, in remote mode, the host's connections to the guest's screen port (`ScreenPort`) |
| `internal/runurl` | the one URL check for URL runs (host and agent; it becomes a guest command-line arg) |
| `internal/staticinfo` | PE/ELF static info of each new submitted file (stdlib only, hostile input: recovers, caps counts/strings, bounded work); host-written `static` event from `web/samplefiles.go`, joined by SHA-256 like capa (`analysis/static.go`); packer hints tag T1027.002 (weight 2); `upx.go` holds the "UPX!" search windows, set from the real UPX output in `testdata/` (its README says how it was made; `upx_test.go` reads it). `ordinals.go` and `ordinals_oleaut32.go` are pefile's FROZEN imphash tables: never edit them; `TestImphashOrdinalTablesAreTheFrozenPefileTables` pins every entry, `TestImphashMatchesPefileIncludingWinsockOrdinals` and `TestImphashMatchesPefileForOleaut32OrdinalImports` pin pefile's hash |
| `internal/sample` | hashes of the uploaded zip and its entries (bounded; nothing extracted); `Each` streams the entries, under the same bounds, to `web/samplefiles.go`, which stores them via `guestapi.StoreDrop` (the one writer of drops dirs) |
| `internal/analysis` | events → UI cards; GeoIP, exclusion lists; ATT&CK tags + verdict (`attack.go`; Linux loader rules in `stager.go` over `cmdchain.go`, a bounded shell-line reader); per-process tree marks scored like the verdict, attributed only by the PID an event names (`proctags.go`, `Card.PID`). Pure, no network |
| `internal/ai` | Ollama via the OpenAI-compatible API |
| `internal/web` | `127.0.0.1:5006` UI: JSON API + one embedded `static/index.html` |
| `internal/e2e` | whole-stack tests; `browser_test.go` drives the real UI in headless Chromium through the API to the real agent loop (fakes: libvirt, Windows OS readings, LLM). Skips without Chromium; `CHERRY_E2E_ARTIFACTS=dir` saves step screenshots. `linux_test.go` runs the REAL Linux agent on the host (live /proc, TCP table; autostart files under a temp root). `qemu_test.go` drives a real QEMU's VNC through the Screen tab (runs when qemu + /dev/kvm exist). `remote_screen_test.go` drives a remote guest's Screen tab and replay screenshots through the real agent loop, guest API, host relay and browser (a fake desktop answers; skips without Chromium). `screen_zlib_test.go` has the page's zlib decoder against scripted, hostile and real (x11vnc, when installed) servers. `vm_test.go` (opt-in, `CHERRY_VM_E2E=1`) is a real Debian guest end to end; its TestMain doubles as the guestfwd relay |

## Landmines

- **`/api/vnc` is the sandbox's keyboard and mouse**: the VNC display has no
  password and listens on 127.0.0.1 only (`vm/xmlgen.go`); the bridge's
  same-origin check (`web/vnc.go`) is what stops other web pages driving it.
  `TestVNCRefusesOtherOrigins` guards it. In remote mode the same endpoint
  relays a guest's screen (`web/screen.go`): the page still speaks security
  None to the host, which authenticates to the guest itself, so the same
  check guards both (`TestRemoteScreenRefusesOtherOrigins`).
- **The host dials a remote guest's screen only through `guestscreen.Dialer`**:
  the session-bound guest on `config.ScreenPort`, inside the guest nets, never
  an address from a request, the page or the guest (SSRF; the guest reports a
  password and nothing else). `TestDialsOnlyTheBoundGuestOnTheScreenPort` and
  `TestRemoteScreenDialsOnlyTheBoundGuestWhateverTheRequestSays` guard it.
- **The screen password lives in memory only** (`session.Secret`, prints and
  marshals as `[redacted]`): never an event, a log line, argv, an env var or the
  browser. The agent's helper gets it on stdin; no log, helper line or error text
  may carry it (`TestScreenPasswordIsNeverInTheAgentsLog` and siblings). rfb never
  speaks or accepts security None (`TestServerOffersOnlyPasswordAuthAndHangsUpOnNone`).
- **zlib screen rectangles are ONE zlib stream per connection** (#45): the
  compressor in `rfb/zlib.go` is never reset or recreated mid-connection, and
  every rectangle ends in a sync flush, because the page keeps one
  `DecompressionStream` (it cannot restart) and takes a rectangle as complete
  when w*h*4 bytes came out. The page also bounds that output and the data's
  length (`static/index.html`, ZLIB RECTANGLES). The host's own client offers Raw
  only on purpose (`client.go`). `TestZlibRectanglesShareOneStreamAcrossUpdates`
  and `TestScreenTabReadsARealX11vncsZlibRectangles` guard it.
- **Helper protocol** (`agent/screen.go`): stdin = one password line, EOF = exit;
  stdout lines `ready` (listening: only then is the password reported) and `input`
  (announced BEFORE the injection, at most 4/s); everything else is log text and
  `lineWriter` flattens its newlines so it cannot forge those two lines.
- **Screen and simulated user share one desktop**: analyst input is relayed
  (`Yielder`) so `human.go` stands still 20 s after the last sign; it must not
  click dialogs meanwhile (`TestHumanDoesNotClickDialogButtonsDuringAYield`).
- **Offline runs depend on the VM's snapshot**: the `<filterref>` must be in
  the domain XML when the clean snapshot is taken (a revert restores the
  XML). `Manager.Run` refuses an offline run on a VM without it and leaves
  the VM off; never loosen that to "run anyway", it would put live malware
  online. `TestOfflineRunRefusesAVMWithoutTheFilter` guards it.
- **Host ↔ agent wire contract** (`internal/guestapi` doc comment): port 8000,
  `/currentsession` returning exactly `no`, and the event field names that
  `internal/analysis` reads. `TestPostedPayloadFieldNamesMatchHostAnalysis`
  guards the field names; change both sides together.
- **Windows-only code does not compile on Linux.** `go vet ./...` on Linux
  skips `*_windows.go`; run the GOOS=windows vet in `just check` after touching
  the agent.
- **Linux persistence rides the "reg" event**: rows with a `PSPath` starting
  with `/` are autostart files (`agent/persist.go`), shown as "Autostart file
  written" (`analysis.regCard`). Keep both sides in step.
- **The Linux agent skips kernel threads** (kthreadd's children): kworkers
  rename themselves constantly and flooded the process feed.
- **One guest per session** (`session/guest.go`): the first guest address to
  GET /currentsession, /download or /url claims the run (or only the one
  the Run form names); every other address is refused by the guest API and
  not recorded by the proxy/DNS (`Store.Records`). The address is
  `r.RemoteAddr`, so never put a proxy in front of :8000. Guest posts go
  through `Store.AppendFrom`, never `Append`. A run without a named guest
  still PCAPs the whole remote NIC (`internal/pcap`). Guarded by
  `TestSecondGuestCannotJoinARunningSession` and its siblings.
- **Guest API and proxy accept only guest -> host traffic** (`internal/netguard`):
  they listen on all addresses but close any connection that is not from a VM
  network to the host's address on it (`vm.Manager.GuestNets`). Tests that
  dial these ports must use a guarded listener or the handlers directly.
- **libvirt is optional at start** (`cmd/cherry/offline.go`): if it cannot be
  reached, the UI and replay still run and every VM action returns the
  connect error. New VM methods must be added to both `machines` and `offlineVM`.
- **Bridge `cherry0`, ports 8000/8080/8053** are keyed in `internal/config`,
  `internal/firewall` and the VM network XML. Runs are refused until
  `cherry firewall` has written `/run/cherry/firewall.json` (stamp.go).
  **Changing what `Ruleset` installs means bumping `firewall.RulesVersion`**,
  or upgraded hosts keep running with the old rules.
- **The MITM CA is baked into the VM snapshot.** Deleting `config/ca/` means
  re-running the agent install in the guest and re-taking "Save snapshot".
- **The UI refuses other sites** (`web.Server.ServeHTTP`): Host must be an IP
  literal or `localhost` (anti DNS rebinding, 421), and POSTs must be
  same-origin (`http.CrossOriginProtection`, 403). Tests built with
  `httptest.NewRequest` must set a local Host (the web env helper does).
- **The Remcos extractor has never seen a real sample**: it is built from
  published format descriptions and tested on synthetic PEs (`malcfg/remcos.go`
  says which source backs each detail and where sources disagree). Treat a
  change to it as unverified until the isolated lab confirms it. `malconfig`
  must stay in `guestapi.hostOnly` (`TestGuestCannotForgeTheHostsGuestRecord`):
  a guest-posted one would put addresses of the sample's choosing into the
  STIX/MISP exports.
- **Event data is attacker-controlled** (malware in the guest writes it). The
  UI renders it with `textContent` only; analysis never resolves guest-supplied
  hostnames (DNS leaks and stalls).
- **ATT&CK weights are per technique ID** (`analysis/attack.go` `weights`): two
  rules that share an ID share a weight, and every `technique` var must be in
  that list. The loader beacon is T1071, not T1071.001, only so it can weigh
  3 while the no-User-Agent rule keeps 2. Every weighted ID must exist in the
  embedded matrix (`matrix_test.go`). `cmdchain.go` reads guest command lines:
  keep every loop bounded (`TestStagerReaderStopsAtItsBounds`), no resolver.
- **Firewall netns tests** run in an `unshare -Urn` child when not root and
  report a child PASS as SKIP; a child failure fails the test.
- **Session files** are JSONL with millisecond `ts`. Older formats are not read.
- `db/` data files ship in git and are required at start (`checkRequirements`).
- **Licensing:** Cherry is MIT OR Apache-2.0. `NOTICE` must keep the original
  BSD-3-Clause notice (Cherry derives from a Python project by Lyam Zambaz) and
  the MaxMind GeoLite2 attribution. Never delete or trim it.
- Local settings live in `.env` (gitignored); document new keys in `.env.example`.
