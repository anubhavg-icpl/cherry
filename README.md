# Cherry

Run a suspicious file in a throwaway VM and watch what it does, live, from your browser. On your own machine, with nothing uploaded anywhere.

Cherry is a self-hosted interactive malware sandbox in the style of ANY.RUN. One Go binary drives a KVM guest through libvirt, decrypts the guest's HTTP(S) with a host-side proxy, records processes, persistence and connections from a guest agent, and shows it all live and as a replayable timeline.

## What it records

| Lane | Source | What you see |
|---|---|---|
| Processes | guest agent | every process started, parent, PID, path, command line, as a tree |
| Persistence | guest agent | Windows: Run/RunOnce, services, Winlogon and other autostart registry values. Linux: cron, systemd units, shell profiles, XDG autostart, `ld.so.preload`, SSH keys, sudoers |
| Network | guest agent + GeoIP | outbound TCP connections with country, minus Microsoft and local noise |
| HTTP(S) | host MITM proxy | method, URL, headers and body of every request, TLS decrypted |
| Files | guest agent | files created, changed or deleted in the usual drop folders, with SHA-256; dropped files downloadable |
| DNS | host DNS recorder | every lookup (to any resolver) with its answers, over UDP and TCP |
| Screen | libvirt | a screenshot every 3 seconds, scrubbable in replay |

Each event can be sent to a local LLM (Ollama) for a second opinion.

## Guests

| Guest | Status |
|---|---|
| Windows 10 / 11 | supported |
| Linux, deb family (Debian, Ubuntu) | supported (systemd, amd64) |
| Linux, rpm family (Fedora, Rocky, Alma) | supported (systemd, amd64) |

The host must be Linux with KVM and libvirt.

## Install

```sh
just build                     # ./cherry, bin/cherry-agent.exe and bin/cherry-agent-linux
sudo ./cherry firewall -install-unit   # isolate the guest network, now and at every boot
./cherry                       # UI on http://127.0.0.1:5006
```

Then follow [docs/GETSTARTED.md](docs/GETSTARTED.md) to create the VM, install the guest agent and save a clean snapshot. Day-to-day use is in [docs/USAGE.md](docs/USAGE.md).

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

Malware runs with internet access so it behaves normally. Its traffic leaves through your connection and can reveal your public IP: route the host through a VPN or a dedicated uplink. The guest cannot reach your LAN or the host, apart from the two Cherry ports. A VM is strong isolation, not perfect isolation. Use a machine you can afford to lose.

## Development

```sh
just check     # gofmt, vet (host + Windows agent), all tests with -race
just e2e       # browser-driven UI → API → guest agent → UI test, saves screenshots
just e2e-vm    # a REAL Debian guest under QEMU/KVM: agent install (command and .deb),
               # sample typed in through the Screen tab, cards from the guest, URL run
```

The browser test needs Chromium or Chrome and skips without it. CI runs both on every push.
Set `CHERRY_E2E_HEADFUL=1` on any browser-driven test (`just e2e`, `just e2e-vm`,
`just e2e-libvirt`) to watch it in a visible Chromium window.
`just e2e-vm` needs `qemu-system-x86_64`, a usable `/dev/kvm` and Chromium, but no root,
libvirt or bridge (QEMU user networking); it downloads a pinned, checksummed Debian cloud
image (~400 MB) once into `~/.cache/cherry-e2e` and takes a few minutes. Not in CI.

`just e2e-libvirt` runs the whole of Cherry for real: the `cherry` binary on the system
libvirtd, `sudo cherry firewall`, snapshot and revert, and the guest's DNS, HTTP and HTTPS
captured on their way to the internet. It changes the machine while it runs (a libvirt VM
and network, the `inet cherry` nftables table) and removes them afterwards. It needs the
`libvirt` group, passwordless sudo, `xorriso`, internet access, Chromium, Cherry's ports
free, and no existing `linux-deb_cherry` VM, which it refuses to touch.

## Acknowledgements

Cherry began as a Go rewrite of a Python sandbox by Lyam Zambaz (BSD 3-Clause). Their notice, and the attributions for bundled data (MaxMind GeoLite2, Microsoft public IP ranges), are in [NOTICE](NOTICE).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

Detection rules are not part of Cherry: YARA and Suricata rules are data you put in `rules/` and Cherry loads at run time. The optional CAPEv2 YARA pack (`just yara-cape`, see [docs/GETSTARTED.md](docs/GETSTARTED.md)) is GPL-3.0 and is downloaded on your machine, never shipped in this repository.
