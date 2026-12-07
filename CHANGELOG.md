# Changelog

All notable changes to Cherry. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- The Screen tab of a remote (cloud) guest receives its screen
  compressed (#45). The agent's screen server speaks the RFB zlib
  encoding (type 6, `internal/rfb/zlib.go`) as well as Raw, and the page
  asks for it first and inflates it with the browser's own
  `DecompressionStream`; a server or a browser that cannot keeps
  working in Raw, as before. Measured through the agent's screen server
  on the lab's screenshots (docs/screenshots), one core, zlib BestSpeed:
  the first frame of the Linux XFCE desktop, 800x600, is 1,920,000 bytes
  raw and 34,571 bytes of zlib data in 15 rectangles (55x smaller,
  1.3 ms of CPU). The Windows Server 2025 screenshot shows the desktop
  scaled to 89% in the tab (713x535, 1,525,820 bytes raw), which is
  74,805 bytes in 12 rectangles (20x, 1.6 ms); the native frame was not
  captured. At the 80 KB/s of the lab's tunnel that is about 0.4 and
  0.9 seconds, against the 30 seconds the raw frame took (arithmetic
  from the sizes, not a measurement). The default zlib level takes 3.2
  and 3.4 ms for 12-13 percent fewer bytes; on a photo-like frame
  BestSpeed is 1.8 ms against 30 ms, which is why the agent, which runs
  beside the sample, uses it (`BenchmarkFirstFrame`).
- The page bounds what a hostile screen server can make it inflate: the
  data's length is checked before it is read, a rectangle inflates into
  exactly its own pixels (more is refused as it arrives, less after a 2
  second stall), and a bad stream ends the connection with the reason on
  screen. A frame is drawn band by band as it arrives.
- NOT YET RE-RUN IN THE AWS LAB: the compression was checked in headless
  Chromium 156 against the agent's own screen server, a real x11vnc and a
  real QEMU (which both answered in zlib), and its inflater alone, on
  real bands, in Firefox 159. Not tried: a Windows agent, Safari (a
  browser that cannot inflate the way the page needs is detected when the
  tab connects, and gets Raw), and a screen server that does not flush
  after each rectangle, as x11vnc, QEMU and the agent do (it would fail
  after the 2 second stall, with a message).

### Changed
- The Screen tab says "Receiving the first frame… N KB" from the end of
  the handshake until the first picture is in, and "Connected" only then.
  Before, it said "Connected" over a black canvas for as long as the
  first frame took (#45).
- The README's "Known limitations" entry and docs/REMOTE-GUESTS.md say
  what the compression changed and that the lab has not timed it yet.

## [0.3.0] - 2026-12-07

### Added
- Screen tab and replay screenshots for remote (cloud) guests (#40, #44).
  A remote guest serves its own screen and the host connects to it on
  TCP 5900: the host dials only the guest bound to the run, authenticates
  with VNC Authentication (a password that is new whenever a screen server
  starts, reported over the agent channel, kept in the host's memory only,
  never shown to the browser), and never connects to a server that offers
  no password. Replay screenshots are stored every 3 seconds, as for a
  local guest. Without a screen server the Screen tab says why there is
  none instead of showing an empty canvas (and the host logs a repeating
  screenshot failure once per cause).
- `cherry-agent install|run -screen` (Windows): a built-in RFB 3.8 screen
  server (Raw encoding; GDI capture; SendInput) started in the console
  user's desktop session by the agent, with its process hidden from the
  run's reports, restarted with a new password if it exits. The installer
  adds a Windows Firewall rule admitting only the Cherry host to port
  5900. Verified on Windows Server 2025 in the AWS lab (see
  docs/REMOTE-GUESTS.md for what was and was not tried).
- `cherry-agent install|run -screen-password-file <path>` (any OS): for an
  image that runs its own VNC server (a Linux desktop); the agent reports
  the first line of that file as the screen password. docs/REMOTE-GUESTS.md
  has the port rule (host to guest, TCP 5900 only), the Windows notes and
  limits, a Linux desktop image recipe (x11vnc, built and
  booted in the AWS lab from Ubuntu 24.04) and a table of what the tab says when there is no screen.
- The simulated user now stands still while the analyst drives the screen:
  typing and a click without a move count as the analyst too (before, only
  a cursor jump did), for 20 seconds after the last sign, and it clicks no
  dialog in that time.
- Malware configuration extraction (#39), starting with Remcos. A new
  "Malware configuration" lane shows the family, its C2 servers
  (`host:port`, with TLS when the configuration says so) and the settings
  the build carries (botnet name, mutex, license, install and persistence,
  keylogger, and so on). The host reads every PE file the run stores (the
  sample's files and the guest's drops) and, when YARA names the family,
  its memory dumps, in a new package (`internal/malcfg`) where each family
  is one extractor. The result is a host-only `malconfig` event, so a
  guest cannot forge one. The C2 hosts join the IOCs tab, the HTML report
  and the STIX and MISP exports, marked as C2 servers named by a
  configuration, under the same public-address rules as every other
  indicator. A configuration scores nothing in the verdict.
- NOT VERIFIED AGAINST A REAL REMCOS SAMPLE: the Remcos reader follows
  published descriptions of the format (Elastic Security Labs,
  shadowshell.io, Fortinet and others, each cited in
  `internal/malcfg/remcos.go`) and was tested only on synthetic PE files,
  one of them carrying the decrypted 4.2.0 configuration shadowshell.io
  published (encrypted again by the test). No GPL decoder code was read or
  copied. A run on a real sample in the isolated lab is still needed.
  From a memory dump it finds a configuration only if the dump kept the PE
  headers and the resource section.
- ATT&CK rules for Linux first-stage loaders, which scored only
  "suspicious" while their payload never arrived (#43). A command line that
  fetches a file (wget, curl, tftp, busybox ftpget) and then runs that same
  file is T1105; a chmod that makes it executable adds T1222.002, and the
  two together are "malicious". A process that runs from /tmp, /var/tmp or
  /dev/shm under a name that is not its file's is T1036.005. An HTTP GET to
  a bare IP with three or more single-letter parameters, the shape of the
  beacon in Mirai's loader, is T1071; with a connection to an unusual port
  it is "malicious". A download piped into a shell is now also found behind
  sudo, a shell's path or busybox. Builds, installs and package managers
  stay clean. Not yet re-tested on the lab's own Mirai and Gafgyt runs
  (needs the lab): Mirai's run was offline, so its beacon was never seen.
- imphash for PE files that import oleaut32.dll by ordinal; they showed
  none. The ordinals are named from pefile's frozen imphash table
  (`internal/staticinfo/ordinals_oleaut32.go`, MIT, notice in NOTICE). On the
  one file checked, the hash equals what pefile's current source and YARA-X
  1.25 return; pefile's 2024.8.26 release, which predates that table, gives
  a different one. A test pins every entry of the table.
- Real UPX 5.3.1 output in the tests: a packed 32-bit PE, a packed 64-bit PE
  (with its unpacked original as the control) and a packed ELF, each a few
  KiB, in `internal/staticinfo/testdata` with a README on how they were made.
  No MPRESS file was available, so MPRESS stays untested (#42).

### Fixed
- The Linux desktop image recipe (docs/REMOTE-GUESTS.md): `-listen <ip>`
  alone left x11vnc listening on IPv6 on every interface (`[::]:5900`),
  seen when the image was built in the lab. The launcher now passes
  `-no6 -listenv6 ::1`, so the server listens only on the guest's address
  (and IPv6 loopback).
- docs/REMOTE-GUESTS.md: the host's Cherry directory must not be mode 700
  for another user, or `dumpcap` (capture capabilities only, even as root)
  cannot write the run's PCAP; the lab hit this with files unpacked as
  `ec2-user`.
- A UPX-packed 64-bit PE was not flagged by its "UPX!" header unless its
  section names still said UPX: UPX writes the header five bytes past the
  end of the PE headers there, and the search stopped at the headers' end.
  It now looks where UPX's own unpacker does (from 64 bytes before the first
  section's data, 1 KiB), so renamed sections no longer hide it (#42).
- A UPX-packed PE built with a symbol table (an unstripped C build, any Go
  program) got no static information at all. UPX copies the symbol table
  pointer from the file it packs, so it points past the end of the smaller
  packed file, and the PE parser refused the whole file (#42).

### Changed
- `dev/record -screen N -type TEXT`: the recorder shows the guest's live
  desktop (time-lapsed while the first frame arrives) and has the analyst
  click into it and type, through the page's own input handlers.
- The README's "Known limitations" entry for cloud guests now says what
  the lab verified and what it did not, and that the first raw frame is
  slow over a slow link (#45).
- The README demo video is replaced: a fresh Windows Server 2025 cloud
  guest in the AWS lab, the live desktop in the Screen tab with the
  analyst typing into it, a harmless sample that imitates malware, then
  the verdict, tree, ATT&CK and IOCs. Screen tab screenshots of that guest
  and of the Linux desktop image are added to the gallery.

## [0.2.0] - 2026-12-07

### Added
- Threat marks on the process tree, as ANY.RUN shows them: each process
  gets a level badge (scored with the session verdict's own weights and
  thresholds, over that process's events only), a chip per ATT&CK
  technique and a chip per YARA family found in its memory dumps. A chip
  opens the events behind it. Events are attributed only by the PID they
  name themselves (a process start, a connection's owner, a memory dump);
  registry, file, DNS and HTTP events name no process and mark no node.
  The HTML report's process tree shows the same marks.
- docs/REMOTE-GUESTS.md: running Cherry with cloud guests (remote-guest
  mode): the network layout and isolation rules the AWS lab used, the
  host's settings and firewall, building Windows and Linux guest images,
  and submitting runs.
- A demo video in the README (docs/media/demo-windows.mp4): a real Remcos
  sample analysed on a Windows Server 2025 guest in the isolated AWS lab,
  recorded from the UI with dev/record. `-submit` starts the run from the
  lab host through `POST /api/run` so live malware never reaches the
  recording machine.
- `go run ./dev/record`: records a demo video of Cherry's UI. It drives
  the real UI in headless Chromium like an analyst (choose the guest,
  upload, run, watch the cards arrive, then the process tree, ATT&CK, IOCs
  and a card's details), with a caption per step, a time-lapse while the
  run is in progress, and ffmpeg H.264 output.
- README "Known limitations" section: no Windows desktop view for cloud
  guests (#40), dormant-offline samples (#38), no configuration extraction
  (#39), packer detection unverified on real files (#42), Linux loaders
  unnamed (#43), no macOS guests.
- README screenshots from a real Debian guest: `just readme-shots` runs the
  real-VM test with `CHERRY_README_SHOTS` and saves every tab of the live
  session, plus the static analysis of a submitted ELF, to
  docs/screenshots. The README now covers memory dumps, YARA families,
  static analysis, IOCs, the verdict, remote guests and the lab results.
- An IOCs tab in the analyst UI: the sample's, its zip entries' and the
  dropped files' SHA-256 (with file names), and the public IP addresses,
  domains and URLs of the session, each value and each list one click to
  copy, plus "Copy all". A Defang toggle switches to `hxxp://` and `[.]`
  for pasting into tickets. It follows a live run and the replay slider.
  The values come from `GET /api/sessions/{id}/iocs`, built on the same
  extraction as the STIX and MISP exports, so the three never disagree
  (private addresses and local names stay out of all of them).
- The HTML report has an "Indicators of compromise" section with the same
  values, defanged: reports get mailed, and a live URL there is a link.
- Static information for a submitted PE or ELF, read on the host without
  running it (Go stdlib only; no new dependency): format, machine,
  subsystem, compile time, entry point, sections with virtual/raw size,
  entropy and exec/write flags, whole-file entropy, overlay, imports by DLL
  with an imphash that matches pefile's (Winsock ordinals included; none
  rather than a wrong one for oleaut32 ordinals), export count, Authenticode
  presence (not validated), .NET; for ELF the interpreter, static/dynamic,
  stripped and DT_NEEDED. Shown as "Static" rows in the submitted file's
  Details and in the HTML report. Packer hints (UPX/ASPack/MPRESS-style
  section names, the "UPX!" header, an executable section with entropy
  over 7.2) tag T1027.002 Software Packing, suspicious alone, never
  malicious alone.

### Fixed
- A pre-existing file the sample modified (a user's `.bashrc`) is no longer
  listed as a dropped-file IOC in the IOCs tab, the report and the STIX and
  MISP exports; a file the sample created and then rewrote still is (#41).

## [0.1.0] - 2026-12-06

### Added
- A simulated user for autorun runs on Windows guests: the agent starts
  `cherry-agent human` in the console user's session (CreateProcessAsUser,
  like URL runs) just before the sample, and stops it with the session. It
  glides the cursor along smooth, randomized curves (pauses only between
  glides), clicks confirming buttons (OK, Yes, Run, Install, Next, I
  Agree...; never No/Cancel/Don't/Deny) of dialogs and of the sample's own
  windows, clicks the bare desktop and scrolls now and then, and backs off
  for 20 s when the analyst moves the mouse. Lumma Stealer, Formbook and
  Vidar idled for minutes on lab runs; LummaC2 is documented to wait for
  cursor movement whose successive 50 ms steps turn less than 45 degrees.
  The helper's process is never reported nor dumped as the sample's. On by
  default; `cherry-agent run -human=false` or `CHERRY_AGENT_HUMAN=0` turns
  it off.
- Linux process memory dumps for YARA, same contract, caps and schedule as
  Windows (early dumps, the 30 s / 120 s rounds, "end"): `/proc/<pid>/maps`
  picks the regions (executable first, anonymous code included: a UPX-packed
  ELF unpacks there; system libraries, `[vdso]`/`[vvar]` and devices left
  out; the sample's own image kept even after it deleted itself) and
  `/proc/<pid>/mem` is read around unreadable pages. Dumps wait in
  `/var/lib/cherry-agent/memdumps`. A real Mirai run on Ubuntu 24.04 matched
  nothing statically; Windows RATs were identified only from their dumps.
- The Linux agent reports what a Mirai-style sample does to hide: a child
  it forks without exec (daemonizing, workers) shows as a process named by
  the comm it runs under, with the forking sample as parent and a Note; a
  rename of a sample process (`prctl(PR_SET_NAME)`, `/proc/<pid>/comm`)
  shows as a process event with the new name and a Note. Only the sample's
  own process tree, bounded; one card per PID with the poller.
- Memory dumps of samples that die young: each new process of the sample
  is also dumped 3 s and 8 s after the agent first sees it, and a crashing
  one is dumped the moment WerFault.exe names it (`-p <pid>`), while
  Windows Error Reporting still holds it (reason "exit"). On a lab run
  Snake Keylogger crashed at 16 s and AsyncRAT at about 10 s, before the
  30 s round, and got no dump. Same caps (16 processes, a process dumped
  several times holds one slot); WerFault itself is never dumped. Early
  dumps report reason "interval", which the host already shows.
- YARA scans the submitted sample itself: when a run starts, the files of
  the zip (bounded by the sample limits and half the session's drop quota)
  are stored in the session's drops in the background and scanned like
  drops; each shows as a "Submitted file" card with its matches and a
  download. On a real lab run AsyncRAT and njRAT scored "none 0" although
  the analyst's rules matched the submitted .exe: only guest drops were
  ever scanned.
- "Process memory dump" cards for the agent's "memdump" events: the dump,
  uploaded as a drop, is YARA-scanned by the host and its matches join the
  card by the host's hash (guest fields are truncated and validated).
- A YARA rule that names a malware family (CAPE's meta `cape_type`, e.g.
  AsyncRAT_kingrat) makes a run malicious on its own; generic rules still
  need two. Matches carry the family in a new optional `family` field.
- Go implementation: one host binary (`cherry`) and one guest agent
  (`cherry-agent`, a Windows or systemd service), no Python, PowerShell or shell scripts.
- Host-side transparent MITM proxy with its own root CA for guest HTTP(S).
- `cherry firewall`: nftables isolation for the guest network.
- libvirt over its RPC protocol (no cgo), with snapshots and screenshots.
- Analyst UI: Run, Activity and Process tree tabs, live updates, replay with a
  time slider, structured event details, AI verdicts, dark theme, phone layout.
- Linux guests, deb family (Debian, Ubuntu) and rpm family (Fedora, Rocky,
  Alma): a static Linux agent that installs as a systemd service, trusts the
  capture CA in the system store and Firefox, and records processes (/proc),
  TCP connections and autostart files (cron, systemd, shell profiles, XDG
  autostart, ld.so.preload, SSH keys, sudoers) (#13).
- Samples start by themselves, as on any.run: a new "Start the sample
  automatically" option (on by default) makes the guest start the zip's
  file once its baselines are taken, as the logged-in user (a double-click
  on Windows, an exec on Linux). The host picks the entry (the only file,
  or the only program; otherwise the form names it) and serves it at
  GET /autorun only during the run; the session records it.
- Process memory dumps on Windows guests, so YARA sees unpacked payloads:
  packed samples hide their family from static rules (a lab run matched 2
  of 12). In an autorun session the agent reads the memory of the sample's
  process tree (including hollowed system binaries such as RegAsm.exe) and
  of any other new process outside %SystemRoot% / Program Files, 30 s and
  120 s after the start: executable regions first, then private heaps, at
  most 32 MiB per process, 16 processes and 256 MiB per session, skipping
  Windows' own modules. Each dump is uploaded as the drop
  `memory:<pid>:<image>` and reported in a `memdump` event; unchanged
  memory is sent once. A process that exits without crashing before its
  first early dump is missed (no termination hook).
- Remote guests: with CHERRY_REMOTE_IFACE / CHERRY_REMOTE_NET /
  CHERRY_REMOTE_HOST_IP set, Cherry drives no VMs and analyses guests that
  already run elsewhere (cloud instances, one fresh guest per run); the
  capture firewall takes `-bridge <guest-facing NIC>`.
- Windows guests report every process start and file write from the
  kernel's own trace (#37, ETW "NT Kernel Logger", read through TDH): the
  command line comes in the event, so a process that lived milliseconds
  is reported in full; a file written and deleted at once is reported as
  created ("deleted before it could be read"). Needs an elevated agent;
  otherwise polling only. Verified on Windows Server 2022 and 2025.
- Process events from a poll and from the kernel are matched by PID and
  image name, not path (#37): seen reporting a process twice, or dropping
  its command line, when the kernel event arrived after the process exited.
- Linux guests report every process start as it happens (#36): the agent
  subscribes to the kernel's process connector (netlink, no eBPF objects,
  no new dependency), so processes that live a few milliseconds, far below
  the 2 s poll, are now recorded with their command line and parent.
  Polling stays as the baseline and the fallback.
- Linux guests also report files the moment a writer closes them (#36,
  fanotify, Linux 5.9+): a payload written, run and deleted between two
  5 s scans is now recorded, hashed and uploaded while it exists, then
  shown as deleted by the next scan.
- STIX 2.1 and MISP exports (#35): "STIX 2.1" and "MISP event" buttons
  download a session's indicators (sample and dropped-file hashes, domains,
  public IPs, URLs) and its ATT&CK techniques. Sandbox-internal addresses
  and local names are left out; ids are stable across re-exports. The MISP
  event is TLP:AMBER, your organisation only, unpublished. The HTML report
  now lists IDS alerts too.
- capa (#33): every dropped PE or ELF is analysed by Mandiant's capa in
  the background (one at a time, 3 minutes each at most). Its capabilities,
  with their ATT&CK and MBC IDs, show on the file card ("Can") and in
  Details, labelled static. They do not change the verdict or the ATT&CK
  tab, which report what the sample did.
- ATT&CK tab (#32): the session's techniques laid out by tactic, from
  MITRE ATT&CK Enterprise v20.1 (generated table, `go run
  ./internal/analysis/attackgen`); click one to see the events behind it.
  Tags follow v20: Clear Windows Event Logs is now T1685.005 (was
  T1070.001) and Disable or Modify System Firewall T1686 (was T1562.004).
- Suricata IDS (#30): when a run ends, its capture is replayed through
  Suricata with the analyst's rules in `rules/suricata/` (e.g. Emerging
  Threats Open). Alerts show in a new "IDS alerts" lane at their packet
  time and count towards the verdict by severity (1 alone is malicious).
  The Activity tab keeps reloading a finished run for two minutes so they
  appear without a refresh.
- Packet capture now records on the VM's own interface (vnetN) instead of
  the `cherry0` bridge: with `br_netfilter` loaded, the bridge showed a
  guest's requests already redirected to the proxy, so no TCP stream
  paired up in Wireshark or Suricata.
- YARA scanning (#31): every file the guest uploads is matched against the
  analyst's rules in `rules/yara/` (any layout: own rules, signature-base,
  YARA Forge) with YARA-X's `yr`, compiled once at startup. Matches show on
  the file card (field and Details) and count towards the verdict: one rule
  suspicious, two malicious.
- Offline runs, "Network: Offline: fake internet" (#34): nothing leaves the
  VM network. The VM's libvirt nwfilter lets the guest reach only the host;
  the DNS recorder answers every lookup with the host's address and the
  proxy answers every HTTP(S) request with a page of its own, all recorded;
  any other connection is dropped. For live malware. Needs a VM created by
  this version (the filter must be in the clean snapshot); older VMs are
  refused, never run online instead.
- Every run records its packets on the VM network (pcapng, via Wireshark's
  `dumpcap`, up to 512 MiB, without the agent's own reports): "Download
  PCAP" next to the report (#29).
- `just e2e-vm`: Cherry against a real Debian guest under QEMU/KVM, no root
  or libvirt: the agent installed by the UI's command and by the .deb, the
  sample started by typing into the Screen tab, process, autostart, file and
  connection cards from the guest, then a URL run. The Screen tab is also
  tested against a real QEMU VNC server whenever QEMU and KVM are present.
- Browser-driven tests run in a visible Chromium window with
  `CHERRY_E2E_HEADFUL=1` (X11 or Wayland, whichever session is running).
- The real-VM test opens a URL run in the guest user's default browser
  through the agent's real launch path (xdg-open as that user, in their
  session), with a pinned xdg-utils and a stand-in browser.
- `just e2e-libvirt`: the whole of Cherry for real on the system libvirtd
  (network, domain, internal snapshot and revert, screenshots), with `sudo
  cherry firewall` and the guest's DNS, HTTP and HTTPS captured on their way
  to the internet; cleans up after itself. Every step is a click in the UI
  (Create VM, Start VM for install, Save snapshot, Run sample, the tabs,
  Stop VM), paced so a headful run can be watched (`CHERRY_E2E_PACE=<ms>`),
  and the sample runs Atomic Red Team tests: T1543.002 (TeamPCP user
  service), T1037.004 (rc.local via sudo), T1546.004 (.bashrc, .profile)
  and T1105 (download and run).
- Screen tab: the VM's display in the browser, with mouse and keyboard, over
  a same-origin WebSocket (/api/vnc) bridged to libvirt's VNC; no external
  viewer needed. The VM's VNC display now listens on 127.0.0.1 only (it has
  no password); VMs created earlier keep 0.0.0.0 until edited (see
  GETSTARTED, Troubleshooting) (#15).
- URL runs: enter a URL instead of choosing a .zip; the guest agent opens it
  in the logged-in user's default browser (and leaves a shortcut in
  Desktop/temp), after its baseline so the browser is recorded. Only plain
  http(s) URLs are accepted (#19).
- Linux agent packages: `just package` builds a .deb and an .rpm (nfpm);
  installing one sets the agent up with `-host auto` (the guest's default
  gateway), removing it removes the service (#14).
- Files lane: the agent reports files created, changed or deleted in the
  usual drop folders with their SHA-256, and uploads new files up to 32 MiB;
  the analyst can download them (as `<sha256>.bin`). Per-session quotas
  bound what a guest can store on the host (#18).
- The firewall survives reboots: `cherry firewall -install-unit` installs a
  systemd unit that applies it at boot. Cherry refuses to run a sample while
  the rules are missing or from an older version, and the Run tab says how
  to fix it (#23).
- Sessions can be named, tagged and deleted (Edit… beside the session
  picker); the picker shows names and tags. Deleting removes the log, the
  labels and the screenshots, and is refused for the running session (#22).
- Reports: download a session as a self-contained HTML report (no script,
  strict CSP) or as JSON. Runs now record the sample's SHA-256/SHA-1/MD5 and
  those of every file in the zip; the verdict shows the SHA-256 (#21).
- MITRE ATT&CK tags on cards from explainable rules (persistence, execution,
  defence evasion, recovery inhibition, discovery, C2 signs) and a session
  verdict with one reason per technique (#20).
- Dead-drop resolvers (T1102.001): a POST to a Steam profile or Telegram
  channel page, as Vidar does to fetch its C2 (234 POSTs each to
  steamcommunity.com/profiles/<id>/gate and telegram.me/<name>/gate on the
  AWS lab once simulated mouse activity woke it), makes a run malicious; a
  plain visit to such a page is T1102, suspicious only.
- Behaviour rules from real lab runs (Windows Server 2025, offline), which
  scored AsyncRAT, njRAT and RemcosRAT "none": Defender exclusions or
  switch-offs via Add-/Set-MpPreference (T1685, RemcosRAT now malicious);
  a sample re-starting itself with no arguments from a user directory, the
  hollowing shell pattern (T1055.012, AsyncRAT and RemcosRAT); HTTP
  requests without a User-Agent (T1071.001, njRAT). Saved views re-score
  with `CHERRY_LAB_VIEWS=<dir> go test -run TestRescoreLabViews -v ./internal/analysis/`.
- DNS lane: every guest lookup, to any resolver, is recorded with its answers
  by a host DNS recorder that the firewall redirects guest port 53 to (#17).
- Run length with auto-stop: pick 1 to 10 minutes (or no limit), see the
  time left, add a minute while it runs (#16).
- Cherry starts without libvirt: the UI and replay work, VM actions explain
  why they are disabled.
- Tests for every package, a whole-stack test and a browser-driven end-to-end
  test (`just e2e`); CI on every push.

### Fixed
- YARA, capa and Suricata get a HOME when Cherry has none (a systemd
  service): yr 1.25.0 crashed with SIGFPE on a real ruleset without it,
  so drops were never scanned on a service-run host.
- A remote-guest host starts without qemu-img/vncviewer.
- A malware family matched by two rule packs (YARA Forge ships CAPE's
  rules renamed) adds its weight once; both rules are still listed.
- CAPE family names come out right for every cape_type spelling in the
  pinned rules ("X payload", "X Loader"), not only "X Payload".
- `sh -c` run by the guest OS itself (cron, anacron, atd, run-parts,
  systemd, acpid) is no longer tagged T1059.004: cron's debian-sa1 job
  tagged every Ubuntu run.
- rundll32 loading a Windows DLL with no script or URL (svchost's
  `PcaSvc.dll,PcaPatchSdbTask`) is no longer tagged T1218.011; a DLL from
  outside the Windows directory, or mshtml/url.dll fed a script or URL, is.
- A guest can no longer post event types the host writes itself (yara,
  samplefile, capa, ids, sample, dns, httpdump, drop, guest): malware in the
  guest could have forged a YARA match and chosen its own verdict.
- The MITM proxy could hang shutdown: a connection accepted just as the
  run stopped was never closed, so a silent client kept Serve waiting.
- Remote guests: the guest API refused every guest and DNS was forwarded
  to the network address; GuestNets now carries the host's address, as
  the libvirt layer's does.
- A sample deleting its own file is reported even when the analyst's home
  holds more than the scanner's 20000-entry cap: a capped scan used to
  report no deletions at all. The Linux Desktop is now scanned first and
  deletions are reported in every folder walked in full.
- An exec report could be repeated by the poller when a poll that started
  before the exec finished after it.
- One guest per session. With remote guests on a shared subnet (AWS lab),
  any other guest that polled during a run (an image-build instance, a
  stale guest, another analyst's VM) was handed the session and its
  events were mixed into the report. Now the first guest address to ask
  for the session claims it (or only the address named in the Run form's
  new optional "Guest address"), and the claim is recorded as a host
  "guest" event that the report shows. Other addresses get "no" and 409
  from the guest API, and their HTTP(S) and DNS are still relayed but not
  recorded. Posts and drops before any guest has claimed the run are
  refused too, so an agent still reporting the previous run no longer
  writes into the next one. Proxy and DNS traffic from before the claim
  (the agent polls every few seconds) is no longer recorded. The PCAP
  keeps only the named guest; a run without a named guest still captures
  the whole guest-facing NIC in remote mode.
- HTTP(S) to a host with an unreachable address (a CDN edge blackholed on
  this uplink) failed in the guest with 502 Bad Gateway: the redirect had
  already accepted the guest's connection, so its client never tried the
  name's next address. The proxy now does that fallback itself, by the
  request's SNI or Host on the same port. Found by `just e2e-libvirt`.
- New VMs use QEMU's current q35 machine type, which libvirt pins per VM at
  creation, instead of pc-q35-6.2: deprecated in QEMU 11.1, and Create VM
  would fail once a QEMU removes it. VMs created earlier keep pc-q35-6.2
  (see GETSTARTED, Troubleshooting).
- Screenshots were never recorded against a real libvirtd: go-libvirt fails
  to decode the screenshot reply's MIME type after streaming the image, and
  Cherry discarded the image with the error. The streamed image is now kept.
  Found by `just e2e-libvirt`.
- The guest agent started no new session when the analyst stopped a run and
  started the next within one poll interval (5 s): it never saw "no", kept the
  old session's collectors and fetched neither the new sample nor URL. It now
  compares session ids. Found by the real-VM test.
- The guest can no longer add events to a stopped session: `/api/post`
  answers 409 outside an active session, as the proxy already did.
- The UI refuses cross-site requests and DNS-rebound host names, so another
  web page cannot start a run or read sessions (#12).
- The guest API and MITM proxy accept only connections from the VM networks;
  LAN hosts can no longer post events or use the proxy (#11).
- Replay at second N now includes every event labelled "+N s".
- The first VM screenshot is taken when a run starts, not 3 seconds later.
- Guest DHCP and DNS are allowed through the firewall.
