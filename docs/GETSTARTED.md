# Install

Cherry runs on **Linux hosts** and analyses **Windows 10/11** and **Linux
guests** (deb family: Debian, Ubuntu; rpm family: Fedora, Rocky, Alma; systemd,
amd64). Everything is Go: the host (`cherry`) and the guest agent
(`cherry-agent`). Nothing else is installed inside the VM.

## Prerequisites

- Go 1.27+ and git
- KVM, QEMU (provides `qemu-img`) and libvirt, running as the system daemon
- Optional: Mandiant's capa (`capa` on PATH: the standalone binary from
  https://github.com/mandiant/capa/releases; check its sha256 against the
  release) to list what each dropped executable can do. It brings its own
  rules; nothing to configure.
- Optional: Suricata (`suricata` on PATH; 7 or newer, built from the
  signed release tarball at https://suricata.io/download/ if your distro's
  is old) to check every run's capture with IDS rules. Put `.rules` files
  (any folders) in `rules/suricata/` in the Cherry folder, e.g. Emerging
  Threats Open from https://rules.emergingthreats.net/open/, and restart
  Cherry. Its stock `suricata.yaml` is used as is: keep `eve-log` enabled.
- Optional: YARA-X's `yr` on PATH (a single static binary from
  https://github.com/VirusTotal/yara-x/releases; check its sha256 against
  the release), to scan every dropped file with your YARA rules. Put the
  rules (`.yar`/`.yara`, any folders) in `rules/yara/` in the Cherry folder,
  e.g. a clone of https://github.com/Neo23x0/signature-base, and restart
  Cherry: they are compiled at startup, and files that do not parse are
  skipped. Cherry ships no rules. Where to get some:
  - your own, or a clone of signature-base or a YARA Forge release
    (https://github.com/YARAHQ/yara-forge/releases), unpacked under
    `rules/yara/`;
  - CAPEv2's malware-family rules (~114 files, written for unpacked
    payloads, so they fit files dropped at run time): `just yara-cape`
    downloads them at a pinned commit, checks the archive's sha256 and puts
    them in `rules/yara/cape/` with CAPE's `LICENSE`. They are GPL-3.0:
    data Cherry loads at run time, fetched by you and never part of
    Cherry's MIT/Apache source or binaries. If you redistribute them, the
    GPL applies to them.
- Optional: Wireshark's `dumpcap`, for a packet capture of every run
  (`wireshark-cli` on Arch, `wireshark-common` on Debian/Ubuntu); your user
  must be in the `wireshark` group (`sudo usermod -aG wireshark "$USER"`,
  then log in again). Without it runs work, with no PCAP.
- Optional: a VNC viewer on PATH as `vncviewer` (e.g. TigerVNC) for a separate
  VM window. Not needed: the UI's **Screen** tab shows the VM and takes your
  mouse and keyboard.

Debian/Ubuntu:

```bash
sudo apt install qemu-kvm libvirt-daemon-system tigervnc-viewer
```

Arch Linux:

```bash
sudo pacman -S qemu-full libvirt tigervnc
```

Let your user talk to the system libvirt socket, then log in again:

```bash
sudo usermod -aG libvirt "$USER"
```

No KVM host, or guests in the cloud? Cherry can also serve guests that run
elsewhere, one fresh instance per run: see [REMOTE-GUESTS.md](REMOTE-GUESTS.md).

## Build

```bash
git clone git@github.com:anubhavg-icpl/cherry.git
cd cherry
just build          # or the two commands below
# go build -o cherry ./cmd/cherry
# GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o bin/cherry-agent.exe ./cmd/cherry-agent
# GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o bin/cherry-agent-linux ./cmd/cherry-agent
```

`cherry` is the host. `bin/cherry-agent.exe` and `bin/cherry-agent-linux` are
the guest agents; the host serves them to the VM, so build them before
installing a guest.

## Isolate the guest network (do not skip)

```bash
sudo ./cherry firewall                 # WAN interface detected from the default route
sudo ./cherry firewall -wan eth0 -net 192.168.222.0/24   # explicit
```

This writes one nftables table, `inet cherry`, and enables IP forwarding. The
guest can reach the internet but not your LAN; on the host it can only reach
DHCP/DNS (libvirt's dnsmasq), the Cherry guest API (tcp/8000), the capture
proxy (tcp/8080) and the DNS recorder (udp+tcp/8053). Guest HTTP and HTTPS
(ports 80/443) are redirected to the proxy so they are recorded and decrypted;
guest DNS (port 53, to any resolver) is redirected to the DNS recorder, which
logs each lookup and passes it on to dnsmasq.

The kernel forgets the rules at every reboot. To have them applied at boot,
install the systemd unit once (it applies the rules now as well):

```bash
sudo ./cherry firewall -install-unit   # writes and enables cherry-firewall.service
sudo ./cherry firewall -remove-unit    # disables and deletes it, and removes the rules
```

The unit runs this `cherry` binary by its full path, so reinstall the unit if
you move the binary. The WAN interface is detected again at each boot unless
you passed `-wan`.

Cherry will not run a sample while the rules are missing: the Run tab says so
and how to fix it. It knows from `/run/cherry/firewall.json`, which `cherry
firewall` writes and `/run` loses at every reboot, together with the rules.
After updating Cherry it may ask you to apply the rules again, when the update
changed them. A tool that flushes nftables later (`nft flush ruleset`, a
firewalld reload) removes the rules without Cherry noticing: re-run `sudo
./cherry firewall` after doing that.

Re-running replaces the table; `sudo ./cherry firewall -remove` deletes it.

## Get a Windows ISO

Download a Windows 10 or 11 ISO from Microsoft
(https://www.microsoft.com/software-download/windows10ISO). Windows 10 is the
tested guest.

## Start Cherry

```bash
./cherry            # from the repo root; or: ./cherry -root /path/to/checkout
```

The UI opens at http://127.0.0.1:5006 (set `CHERRY_NO_BROWSER=1` to not open a
browser). Ctrl+C shuts everything down cleanly.

## Set up the VM

1. Choose win10 or win11.
2. On the Run tab, under "Prepare the VM", paste the absolute ISO path into
   "Installer ISO path".
3. Keep the default "Host IP on the VM network" (192.168.222.1) or pick one inside the `-net` you gave
   `cherry firewall`. This is the host's address on the VM bridge.
4. Click "Create VM". Open the **Screen** tab to see and use the VM (a separate
   VM window also opens if `vncviewer` is installed).

Install Windows as usual (no product key needed; pick Pro). Do not reuse a
password you use anywhere else. The guest gets its address by DHCP.

## Install the Cherry guest agent

1. In the Cherry UI, pick the Windows version and click "Start VM for install".
   (Linux guests: see [Linux guests](#linux-guests) below.)
   The VM starts and the Output box shows a one-line command, with a
   "Copy install command" button. The same command is served inside the VM at
   `http://<the-ip-you-set>:8000/install`.
2. In the VM, open **Command Prompt as administrator** and run that command. It
   uses Windows' built-in `curl.exe` to download `cherry-agent.exe` from the
   host, then `cherry-agent.exe install`:
   - copies itself to `C:\Program Files\Cherry\`,
   - trusts the Cherry capture CA (LocalMachine Root store),
   - installs and starts the `CherryAgent` Windows service.
3. Re-running the command updates the agent. `"C:\Program Files\Cherry\cherry-agent.exe" uninstall`
   removes the service.

### Linux guests

1. Create the VM from a Debian, Ubuntu, Fedora, Rocky or Alma installer ISO
   (pick "Linux, deb family" or "Linux, rpm family"), install the OS with a
   desktop and a user who can `sudo`.
2. Click "Start VM for install", then in the VM open a terminal **as that
   user** and run the shown command. It downloads the agent with `curl` (or
   `wget`), then `sudo cherry-agent install`:
   - copies itself to `/usr/local/bin/cherry-agent`,
   - trusts the Cherry capture CA in the system store
     (`update-ca-certificates` or `update-ca-trust`) and in Firefox
     (`/etc/firefox/policies`; an existing `policies.json` is left alone),
   - installs and starts `cherry-agent.service` (logs: `journalctl -u cherry-agent`).
3. `sudo /usr/local/bin/cherry-agent uninstall` removes the service.

Or install the agent as a package, built on the host with `just package`
(`dist/cherry-agent_<version>-1_amd64.deb` and
`dist/cherry-agent-<version>-1.x86_64.rpm`). Copy it into the VM, then
**with Cherry running**:

```bash
sudo apt install ./cherry-agent_0.1.0-1_amd64.deb      # Debian, Ubuntu
sudo dnf install ./cherry-agent-0.1.0-1.x86_64.rpm     # Fedora, Rocky, Alma
```

The package puts the agent at `/usr/bin/cherry-agent` and runs the same
installer as the command above, with `-host auto`: the host is the VM's
default gateway, which on Cherry's network is the host. The samples go to the
Desktop of the user who ran `sudo`, or else of the first login account. If
the host could not be reached, the package stays installed and prints the
command that finishes the setup. Removing the package (`apt remove` /
`dnf remove`) stops and removes the service; upgrading keeps it running on
the new version.

Chromium and Chrome on Debian/Ubuntu keep their own certificate database and
do not trust the CA; browse with Firefox, or use `curl`/`wget` in the guest.

## Take the clean snapshot

Click "Save snapshot" (step 3 of "Prepare the VM"). Every run starts by reverting to this snapshot.

## Run a sample

To open a URL instead (phishing pages, drive-by downloads), type it under
"Or a URL" and leave the file empty. The agent opens it in the browser of the
user logged in on the VM screen (log in before running) and leaves a shortcut
to it in Desktop/temp. Only `http://` and `https://` URLs are accepted, and
characters such as spaces or quotes must be percent-encoded. On Linux guests
this needs `xdg-open` (package xdg-utils), present on desktop installs.

For live malware, pick **Network: Offline: fake internet**. Nothing leaves
the VM network: Cherry answers every DNS lookup (with its own address) and
every HTTP(S) request (with a plain page) and records them, and blocks every
other connection, so the sample's C2 attempts are visible without reaching
anyone. Offline runs need a VM created by this version of Cherry: an older
VM is refused (recreate it: delete it and its disk, then Create VM, install
and Save snapshot again).

1. Put the sample(s) in a .zip.
2. On the Run tab, pick the guest system, choose the .zip, click "Run sample".
3. The agent downloads the zip and extracts it to the Desktop `temp` folder of
   the user who installed the agent (on Linux the files are given to that user
   and made executable). Run the sample from there; Cherry records processes,
   persistence (registry keys or autostart files), TCP connections, HTTP(S)
   requests, every packet on the VM network ("Download PCAP", for Wireshark)
   and a screenshot every 3 seconds.
4. Watch the Activity and Process tree tabs. Click "Stop VM" when done. The VM is powered off.
5. Share the result: under the verdict, "STIX 2.1" and "MISP event"
   download the run's indicators and ATT&CK techniques for a SOC tool (a
   MISP or OpenCTI import, a TIP). Review before sharing: the MISP event
   is marked TLP:AMBER and "your organisation only".

## Troubleshooting

- **Screen tab says the VM is not running:** start the VM first. The VM's VNC
  display (port 5901) listens on 127.0.0.1 only and has no password; the
  Screen tab reaches it through Cherry. VMs created before this change listen
  on all interfaces: run `virsh -c qemu:///system edit win10_cherry` (or
  `win11_cherry`, `linux-deb_cherry`, `linux-rpm_cherry`), set
  `listen='127.0.0.1'` on the `<graphics type='vnc'>` line, and save; it
  applies from the next start.
- **Create VM fails with an unsupported machine type `pc-q35-6.2`:** VMs
  created by older Cherry versions pin that type, which newer QEMU releases
  drop. New VMs get the current type automatically; recreate the VM (delete
  it and its disk in `disks/`, then Create VM again).
- **HTTPS certificate warnings in the VM:** the Cherry CA is not trusted. Re-run
  the install command as administrator. The CA lives on the host in
  `config/ca/` and is created on first start. If you delete it, re-run the
  install command in the VM and take the snapshot again.
- **No HTTP captured:** `sudo ./cherry firewall` was not run since boot.
- **Agent log:** `C:\Program Files\Cherry\agent.log` in the VM.

## AI mode (optional)

See [USAGE.md](USAGE.md), section "AI-Mode".
