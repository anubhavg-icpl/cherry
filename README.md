# Cherry

Run a suspicious file in a throwaway VM and watch what it does, live, from your browser. On your own machine or your own cloud account, with nothing uploaded to anyone.

Cherry is a self-hosted interactive malware sandbox in the style of ANY.RUN. One Go binary drives Windows and Linux guests, decrypts their HTTP(S) with a host-side proxy, records processes, files, persistence, connections and DNS from a guest agent, dumps the sample's memory for YARA, and turns it all into a verdict with MITRE ATT&CK techniques. You see it live and as a replayable timeline.

## Demo: a Windows analysis, end to end

[![Cherry on a Windows Server 2025 cloud guest: the live desktop in the browser, the analyst typing into it, then the verdict. 2x speed; click for the full video](docs/media/demo-preview.gif)](https://cdn.jsdelivr.net/gh/anubhavg-icpl/cherry@df7ab5f/docs/media/demo-windows.mp4)

**[▶ Play the full video (2:23, MP4)](https://cdn.jsdelivr.net/gh/anubhavg-icpl/cherry@df7ab5f/docs/media/demo-windows.mp4)**. The preview above runs at 2× speed. The video file is also in the repo, at [docs/media/demo-windows.mp4](docs/media/demo-windows.mp4).

The video was recorded from Cherry's UI with `go run ./dev/record`, on a fresh Windows Server 2025 guest in the isolated AWS lab, offline with fake internet. The sample is **harmless**: a `.cmd` file that imitates what malware does, so there is something to see. It opens Notepad, adds a Run-key autostart, tries a Defender exclusion through PowerShell, copies itself into AppData and calls a made-up update server. The waiting parts are sped up 5×.
- **The live desktop:** the Screen tab shows the guest's own screen in the browser. The analyst clicks into it and types into the Notepad the sample opened.
- **The verdict:** malicious, with the techniques that produced it: T1685 (the Defender exclusion), T1547.001 (the Run key), T1105 (the download), T1059.001 and T1059.003 (PowerShell and cmd).
- **Then:** the process tree, ATT&CK, the IOCs and the card details.
- **Submission:** the sample was submitted from the lab host through Cherry's API, the way live malware is submitted there. Normally you'd upload it from the Run form.

![Activity: the verdict with its ATT&CK techniques above the process, persistence and file lanes](docs/screenshots/activity.png)

## Tested against real malware

Version 0.1.0 was run against 12 MalwareBazaar samples in an isolated AWS lab. Each sample got a fresh guest: Windows Server 2025 or Ubuntu 24.04, offline with fake internet. Cherry's verdicts are compared with the ANY.RUN verdicts that MalwareBazaar records for the same files.

| Sample | ANY.RUN | Cherry 0.1.0 |
|---|---|---|
| AsyncRAT | malicious | **malicious**, family AsyncRAT |
| Remcos | malicious | **malicious**, family Remcos |
| Quasar | malicious | **malicious**, family QuasarRAT |
| AgentTesla | malicious | **malicious**, family AgentTesla |
| njRAT | malicious | **malicious**, njRAT YARA rule, C2 without a User-Agent |
| Snake Keylogger | malicious | **malicious**, self-copy and C2 |
| Vidar | no threats detected | **malicious**: C2 fetched from Steam and Telegram dead drops |
| XWorm | not analysed | **malicious**: Run key, scheduled task, C2 |
| Gafgyt (Linux) | not analysed | **malicious**: crontab, shell-profile hooks, C2 |
| Mirai (Linux) | not analysed | **suspicious**: a first-stage loader beaconing to its C2 |
| Formbook | no threats detected | none: stays dormant offline |
| Lumma | not analysed | none: stays dormant offline |

How the two compare:

| | Cherry | ANY.RUN |
|---|---|---|
| Of the 8 samples both analysed, called malicious | 7 (88%) | 6 (75%) |
| Of all 12, called malicious | 9 (75%) | 6 (50%) |

Read these numbers with care:
- **Different conditions:** Cherry ran offline, while ANY.RUN's verdicts come from its own online runs.
- **Small sample:** 12 samples with one run each shows a direction, not a benchmark.

## What it records

| Lane | Source | What you see |
|---|---|---|
| Processes | guest agent (ETW on Windows, the kernel's process connector on Linux) | every process start (and on Linux every fork and rename), with its parent, PID, path and command line, as a tree |
| Persistence | guest agent | Windows: Run/RunOnce, services, Winlogon and other autostart values. Linux: cron, systemd units, shell profiles, XDG autostart, `ld.so.preload`, SSH keys, sudoers |
| Files | guest agent | files created, changed or deleted, with SHA-256; dropped files can be downloaded |
| Memory | guest agent | the sample's process memory, dumped early, on a schedule, when it crashes and at the end, so YARA sees the unpacked payload |
| Network | guest agent + GeoIP | outbound connections with their country, minus Microsoft and local noise |
| HTTP(S) | host MITM proxy | method, URL, headers and body of every request, TLS decrypted |
| DNS | host DNS recorder | every lookup, to any resolver, with its answers |
| Screen | libvirt, or the guest's own screen server (remote guests) | the guest's display in the browser, mouse and keyboard included, plus a screenshot every 3 seconds for replay. Remote guests need the Windows agent installed with `-screen` or a Linux desktop image with a VNC server ([docs/REMOTE-GUESTS.md](docs/REMOTE-GUESTS.md)) |

The host analyses what the guest sends:
- **YARA** scans the submitted file, every dropped file and every memory dump. A rule that names a malware family makes the run malicious and names the family. Optionally add CAPEv2's family rules with `just yara-cape`.
- **Static information** for PE and ELF files: sections with entropy, imports, imphash, packer hints. The file is read on the host and never run.
- **capa** describes the capabilities of the dropped executables.
- **Malware configuration** (Remcos so far): the C2 servers and settings a family keeps inside its own file, read on the host from every PE file the run stores (the sample's files and the guest's drops) and, when YARA names Remcos, from its memory dumps. Its C2 hosts join the IOCs and the STIX and MISP exports. The reader is built from published research and tested on synthetic files only, not yet on a real sample.
- **Suricata** checks the packet capture.
- **ATT&CK rules** explain every tag they set.
- **The verdict** (none, suspicious or malicious) lists the techniques that produced it.
- **IOCs:** hashes, public IPs, domains and URLs, one click to copy or defang.
- **Exports:** HTML report, JSON, PCAP, STIX 2.1 and MISP.

On Windows, a simulated user moves the mouse and clicks the buttons that confirm, so samples that wait for a human (Lumma's mouse check, for one) see one. Each event can also be sent to a local LLM (Ollama) for a second opinion.

## Screenshots

The first three rows come from a real Debian 13 guest under QEMU/KVM, recorded by `just readme-shots`; the last row is from the AWS lab. The demo sample is a harmless shell dropper: it writes an XDG autostart entry, appends a line to `.bashrc` and holds a connection to a stand-in C2. The zip also carries an ELF that is never run, so the static analysis has something to read.

| | |
|---|---|
| ![Process tree](docs/screenshots/tree.png) **Process tree**: login, shell, the sample's process | ![ATT&CK matrix](docs/screenshots/matrix.png) **ATT&CK**: techniques by tactic, each one opens its events |
| ![IOCs tab](docs/screenshots/iocs.png) **IOCs**: hashes, IPs, domains, URLs; copy or defang | ![Static information](docs/screenshots/static.png) **Static information** of a submitted ELF, read on the host |
| ![Screen tab](docs/screenshots/screen.png) **Screen**: the VM's display, live, mouse and keyboard included | ![Run tab](docs/screenshots/run.png) **Run**: guest, run length, network mode, the sample |
| ![Screen tab, Windows cloud guest](docs/screenshots/screen-windows.png) **Screen, cloud guest**: Windows Server 2025 on AWS, the analyst typing into the Notepad the sample opened | ![Linux desktop cloud guest](docs/screenshots/screen-linux.png) **Linux desktop image**: the screenshot the host took of an Ubuntu XFCE guest, with the sample's terminal |

## Guests

| Guest | Status |
|---|---|
| Windows 10 / 11 | supported |
| Windows Server 2025 | tested on AWS (remote guests), live desktop included |
| Linux, deb family (Debian, Ubuntu) | supported (systemd, amd64); Debian 13 and Ubuntu 24.04 tested |
| Linux, rpm family (Fedora, Rocky, Alma) | supported (systemd, amd64) |

The host is Linux. Cherry can drive guests in two ways:
- **Local:** it manages KVM guests through libvirt, with snapshots and revert.
- **Remote:** it serves guests that run elsewhere, such as cloud instances on their own subnet. Set `CHERRY_REMOTE_IFACE`, `CHERRY_REMOTE_NET` and `CHERRY_REMOTE_HOST_IP`; the setup is in [docs/REMOTE-GUESTS.md](docs/REMOTE-GUESTS.md). There is no revert in this mode, so each run needs a fresh guest. Each session is bound to one guest address.

## Known limitations

- **The cloud guests' Screen tab was slow to show its first frame over a slow link; the fix is not yet timed in the lab.** Cloud guests serve their own screen: the Windows agent installed with `-screen`, or a Linux desktop image running a VNC server. Both were verified in the AWS lab: Windows Server 2025 (live desktop, mouse and keyboard, replay screenshots, a new password after a reboot) and an Ubuntu 24.04 XFCE image. There the frames were raw pixels (1.9 MB for a full 800×600 frame), so through a slow tunnel the first frame took about 30 seconds. They are now zlib-compressed, about 35 KB for the Linux desktop's first frame and 75 KB for a capture of the Windows one, and the tab says how much of the first frame has arrived. That was checked in headless Chromium against the agent's own screen server, a real x11vnc and a real QEMU, but not re-run in the lab, on a real Windows agent or in Safari. The UAC prompt and the lock screen were not tried. ([#45](https://github.com/anubhavg-icpl/cherry/issues/45); setup in [docs/REMOTE-GUESTS.md](docs/REMOTE-GUESTS.md).)
- **Some samples stay dormant offline** (Lumma and Formbook in the lab). They likely need their live C2 before they act; "Internet, recorded" runs are not evaluated yet. ([#38](https://github.com/anubhavg-icpl/cherry/issues/38))
- **Malware configuration extraction covers Remcos only, and is unverified on real samples.** Other families are named but their C2 addresses and keys are not parsed out. The Remcos reader follows published descriptions of the format and has been run only on synthetic files. From a memory dump it finds a configuration only if the dump kept the PE headers and the resource section. ([#39](https://github.com/anubhavg-icpl/cherry/issues/39))
- **Packer detection is checked on real files for UPX only.** UPX-packed PE and ELF files are tested; MPRESS and the other packers (ASPack, Petite, PECompact, NsPack, VMProtect, Themida) are matched by section name and were never tried on a real packed file. ([#42](https://github.com/anubhavg-icpl/cherry/issues/42))
- **Linux loaders get no family name.** First-stage loaders such as the Mirai and Gafgyt samples don't match the full-bot rules. ([#43](https://github.com/anubhavg-icpl/cherry/issues/43))
- **No macOS guests.** Apple's license allows macOS VMs only on Apple hardware.

## Install

Pre-built binaries are attached to each [release](https://github.com/anubhavg-icpl/cherry/releases):
- the host, for Linux amd64 and arm64;
- the Windows and Linux agents;
- `.deb` and `.rpm` packages of the Linux agent.

Or build from source:

```sh
just build                     # ./cherry, bin/cherry-agent.exe and bin/cherry-agent-linux
sudo ./cherry firewall -install-unit   # isolate the guest network, now and at every boot
./cherry                       # UI on http://127.0.0.1:5006
```

Then follow [docs/GETSTARTED.md](docs/GETSTARTED.md) to create the VM, install the guest agent and save a clean snapshot. Optional tools are covered there too: YARA rules, capa and Suricata. Day-to-day use is in [docs/USAGE.md](docs/USAGE.md).

## How it fits together

```
 browser ── 127.0.0.1:5006 ── cherry ── libvirt ── KVM guest (Windows or Linux)
                                │                    │  cherry-agent service
                                │   :8000 guest API ─┘  posts telemetry
                                ├── :8080 MITM proxy ── guest HTTP(S), via nftables
                                └── :8053 DNS recorder ─ guest DNS, via nftables
```

- `cmd/cherry`: host binary (UI, guest API, proxy, `firewall` subcommand)
- `cmd/cherry-agent`: guest agent, a Windows service or a systemd service
- `internal/*`: one package per subsystem; see [AGENTS.md](AGENTS.md)

## Safety

There are two network modes:
- **Offline: fake internet.** Nothing leaves the VM network; Cherry answers every DNS lookup and HTTP(S) request itself and records it. Use it for live malware.
- **Internet, recorded.** The sample's traffic leaves through your connection and can reveal your public IP. Route the host through a VPN or a dedicated uplink.

The guest cannot reach your LAN or the host, apart from Cherry's ports. A VM is strong isolation, not perfect isolation: use a machine you can afford to lose.

## Development

```sh
just check         # gofmt, vet (host + Windows agent), all tests with -race
just e2e           # browser-driven UI → API → guest agent → UI test, saves screenshots
just e2e-vm        # a REAL Debian guest under QEMU/KVM: agent install (command and .deb),
                   # sample typed in through the Screen tab, cards from the guest, URL run
just readme-shots  # the same real-guest run, saving the README's screenshots to docs/screenshots
```

The browser tests need Chromium or Chrome and skip without it. CI runs `check` and `e2e` on every push.
Set `CHERRY_E2E_HEADFUL=1` on any browser-driven test to watch it in a visible Chromium window.

Requirements for the real-guest tests:
- **`just e2e-vm`:** `qemu-system-x86_64`, a usable `/dev/kvm` and Chromium, but no root, libvirt or bridge (it uses QEMU user networking). It downloads a pinned, checksummed Debian cloud image (~400 MB) once into `~/.cache/cherry-e2e` and takes a few minutes. Not in CI.
- **`just e2e-libvirt`:** runs the whole of Cherry for real: the `cherry` binary on the system libvirtd, `sudo cherry firewall`, snapshot and revert, and the guest's DNS, HTTP and HTTPS captured on their way to the internet. It changes the machine while it runs (a libvirt VM and network, the `inet cherry` nftables table) and removes them afterwards. It needs:
  - the `libvirt` group and passwordless sudo;
  - `xorriso`, internet access and Chromium;
  - Cherry's ports free;
  - no existing `linux-deb_cherry` VM, which it refuses to touch.

## Acknowledgements

Cherry began as a Go rewrite of a Python sandbox by Lyam Zambaz (BSD 3-Clause). Their notice, and the attributions for bundled data (MaxMind GeoLite2, Microsoft public IP ranges), are in [NOTICE](NOTICE). Several of its analysis techniques (memory dumps, family YARA, the simulated user) were inspired by CAPEv2. They are reimplemented here, and no CAPE code is included.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

Detection rules are not part of Cherry: YARA and Suricata rules are data you put in `rules/` and Cherry loads at run time. The optional CAPEv2 YARA pack (`just yara-cape`, see [docs/GETSTARTED.md](docs/GETSTARTED.md)) is GPL-3.0 and is downloaded on your machine, never shipped in this repository.
