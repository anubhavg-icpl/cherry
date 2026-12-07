# Remote guests: Cherry with cloud instances

By default Cherry manages local KVM guests through libvirt, with snapshots and revert. In **remote-guest mode** it manages no VMs at all. The guests are machines that already run elsewhere, typically one fresh cloud instance per sample, and their agents report to Cherry over the network. Cherry's 0.1.0 malware lab ran this way on AWS, with Windows Server 2025 and Ubuntu 24.04 guests.

Use remote-guest mode when:
- you have no KVM host,
- you need Windows Server images, or
- you want many guests in parallel.

## How it differs from libvirt mode

| | libvirt (default) | remote guests |
|---|---|---|
| Who starts and discards guests | Cherry (revert to snapshot) | your infrastructure: **one fresh guest per run** |
| Guest isolation | `cherry firewall` on the libvirt bridge | **your network rules** (security groups), plus `cherry firewall` on the host's guest-side NIC |
| Screen tab and screenshots | yes, through the hypervisor | yes (verified on AWS), **if the guest serves its own screen** (the Windows agent installed with `-screen`, or a Linux desktop image running a VNC server; see [The screen](#the-screen-of-a-remote-guest)). Without one the tab says why there is no screen |
| Which guest gets a run | the one VM | each session is bound to one guest address: the one the run names (the **Guest address** field, or `guest=` on the API) or else the first to ask |

Everything else is the same:
- the guest agent;
- every lane: processes, files, persistence, memory dumps, HTTP(S), DNS;
- the analysis: YARA, capa, static information, ATT&CK and the verdict;
- the exports.

## Network layout

```
              mgmt subnet                   guest subnet (e.g. 10.77.2.0/24)
 analyst ── SSH ── [ens5] Cherry host [ens6 10.77.2.10] ──── guest 10.77.2.20
           (tunnel to the UI)                      └──────── guest 10.77.2.21 ...
```

- **The host** has two network interfaces: one on a management subnet (for you) and one in the guest subnet. Its address in the guest subnet is what the agents are installed with.
- **Guests** may reach only the host's guest-side interface. They have no internet access, no route to the management subnet and no cloud metadata service.

The setup that ran Cherry's AWS lab:

| Rule | AWS setting |
|---|---|
| Guests talk only to the host | guest security group: egress and ingress only to and from the host's guest-side security group |
| The host reaches the internet only during setup | management security group: outbound HTTPS only while installing packages and downloading samples, then **no egress at all** |
| No cloud DNS or metadata for the sample | VPC DNS support off before any guest starts; guests launched with the instance metadata service (IMDS) disabled |
| No public addresses on guests | `AssociatePublicIpAddress=false` |
| The host reaches a guest only for its screen | if you use the Screen tab: allow TCP 5900 from the host's guest-side security group **to** the guest security group, and nothing else in that direction (see [The port rule](#the-port-rule)) |

## The host

Cherry's host binary runs on Linux. The AWS lab used Amazon Linux 2023 on a t3.large.

1. Apply the capture firewall on the guest-side interface. Guest HTTP(S) and DNS are redirected to Cherry's proxy and DNS recorder, as in libvirt mode:

   ```sh
   sudo ./cherry firewall -bridge ens6 -net 10.77.2.0/24 -wan ens5
   ```

2. Start Cherry with the remote-guest settings. Setting `CHERRY_REMOTE_IFACE` turns the mode on, and the other two must then be valid or Cherry refuses to start:

   | Variable | Meaning |
   |---|---|
   | `CHERRY_REMOTE_IFACE` | the host's interface in the guest subnet (`ens6`) |
   | `CHERRY_REMOTE_NET` | the guest subnet (`10.77.2.0/24`) |
   | `CHERRY_REMOTE_HOST_IP` | the host's address in that subnet (`10.77.2.10`); the agents are installed with it |

   As a systemd unit:

   ```ini
   [Service]
   Environment=CHERRY_REMOTE_IFACE=ens6 CHERRY_REMOTE_NET=10.77.2.0/24 CHERRY_REMOTE_HOST_IP=10.77.2.10 CHERRY_NO_BROWSER=1
   WorkingDirectory=/opt/cherry
   ExecStart=/opt/cherry/bin/cherry -root /opt/cherry
   Restart=on-failure
   ```

   At startup Cherry logs `remote guests on ens6 (10.77.2.0/24), host 10.77.2.10: no VMs are managed`.

   Keep `/opt/cherry` owned by the user Cherry runs as (root in this unit) and not mode 700 for another user: the packet capture is Wireshark's `dumpcap`, which has only its capture capabilities, so even as root it cannot pass a directory it has no permission for. The lab first unpacked the files owned by `ec2-user` (mode 700), and every capture failed with `could not be opened: Permission denied`.

3. The UI listens on 127.0.0.1:5006 only. Reach it through an SSH tunnel:

   ```sh
   ssh -N -L 127.0.0.1:5006:127.0.0.1:5006 user@<host>
   ```

## The guest image

Build one image per guest system and launch a fresh instance from it for every run.

- **Windows:** install the agent from an administrator prompt with `cherry-agent.exe install -host 10.77.2.10 -home C:\Users\<user>`. Add `-screen` if you want the Screen tab and replay screenshots (see [The screen](#the-screen-of-a-remote-guest)). Then prepare the image:
  - enable autologon for that user, so the sample runs in a real desktop session (the screen server also needs that session);
  - remove Defender, which would delete the sample;
  - disable Windows Update;
  - point DNS at the host on every boot, because new instances get new network adapters. For example, a startup scheduled task running `Get-NetAdapter | Set-DnsClientServerAddress -ServerAddresses 10.77.2.10`.
- **Linux (systemd):** install the agent with `sudo ./cherry-agent install -host 10.77.2.10 -home /home/<user>`. Then prepare the image:
  - for a Screen tab, build a desktop image as described in [A Linux desktop image](#a-linux-desktop-image);
  - point DNS at the host;
  - match network interfaces by name, not MAC address, because clones get new MACs. On Ubuntu that's a netplan `match: {name: "en*"}`;
  - disable cloud-init (`/etc/cloud/cloud-init.disabled`), which would otherwise wait for the metadata service that guests can't reach.

Check the agent hash after installing (`Get-FileHash` or `sha256sum`) against the one you built.

## The screen of a remote guest

A cloud guest has no hypervisor console, so the guest serves its own screen and Cherry's host connects to it. The analyst's browser still talks only to the UI on 127.0.0.1:

```
browser --- UI (127.0.0.1:5006) --- host --- TCP 5900 ---> the guest's screen server
```

- **What the host dials.** Only the guest bound to the run, on port 5900. Neither the page, the API nor the guest can name another address or port, and the host refuses a guest outside the guest subnet or at its own address.
- **How it authenticates.** VNC Authentication. The Windows agent makes a new random password each time it starts its screen server; with a Linux image's own VNC server it is the password in the file you point the agent at. The guest tells the host the password over the agent's own channel (port 8000, accepted from the run's bound guest only) once its screen server is listening. The host keeps it in memory for that run only: never in the session files, a log or the browser, which talks to the UI over the same same-origin loopback WebSocket the libvirt display uses. Cherry never connects to a screen server that offers no password.
- **How far that password goes.** VNC Authentication answers a challenge with DES keyed by the first 8 bytes of the password, so 8 printable characters give about 52 bits, and someone who captures one exchange can guess offline. It keeps casual connections out; it is not a defence against a reader of the guest network. The port rule below and the guest firewall are what keep that reader out, and a guest is used once.
- **Replay.** A screenshot of the same screen is stored every 3 seconds, as with local guests.
- **How the frames travel.** In the AWS lab the slow link was the analyst's SSH tunnel to the UI (about 80 KB/s), not the guest network, so the page asks the screen server for the RFB zlib encoding first and Raw second, the host relays the bytes unchanged, and the browser inflates them. The agent's screen server, x11vnc and QEMU answer in zlib; a server that does not, or a browser without `DecompressionStream`, gets Raw and works as before, only slowly. Through the agent's screen server the first frame of the Linux desktop is 34.6 KB of zlib data instead of 1.92 MB, and a capture of the Windows desktop (the tab had scaled it to 89%, 713×535) is 74.8 KB instead of 1.53 MB, for 1.3 and 1.6 ms of the guest's CPU. At 80 KB/s that is about 0.4 and 0.9 seconds against the 30 seconds of the raw frame (arithmetic from the sizes; the lab has not been re-run). While the first frame arrives the tab says how much of it has come and draws the desktop top-down. The wire format is in `internal/rfb/zlib.go`; the page's decoder, and the bounds that keep a hostile guest's data from exhausting the tab, are in the ZLIB RECTANGLES section of `internal/web/static/index.html`.

### The port rule

Cherry's host must be able to open TCP connections to a guest on port **5900**. Allow them from the host's guest-side security group **to** the guest security group, that port only. It is the one connection in the lab that goes from the host to a guest; everything else still goes from the guest to the host. The run's packet capture leaves it out, as it does the agent's traffic.

### Windows

Install the agent with `-screen`:

```
cherry-agent.exe install -host 10.77.2.10 -home C:\Users\<user> -screen
```

Besides the service, that:
- adds the Windows Firewall rule `CherryScreen`: inbound TCP 5900 from the host's address only, on every network profile (`uninstall` removes it);
- makes the agent start the screen server in the autologon user's desktop session when a run starts. It binds the guest's own address on the route to the host, never every interface, and its process is hidden from the run's reports like the agent's other helpers;
- restarts the server with a new password if it exits, and stops it when the run ends.

While the analyst uses the screen, the simulated user stands still: any pointer movement over the Screen tab's display, click, key press or wheel turn keeps it still until 20 seconds after the last one, and it clicks no dialog in that time. Moving the pointer across the display counts as using it; switch to another tab to let the simulated user carry on.

What does not work, because of how Windows treats input and capture:
- windows of a higher integrity level (UIPI): input from the user's normal session does not reach "Run as administrator" windows;
- the UAC prompt, the lock screen and Ctrl+Alt+Del live on the secure desktop: the screen is not captured there and the Screen tab's Ctrl+Alt+Del button cannot send it. To click through UAC prompts, disable "User Account Control: Switch to the secure desktop when prompting for elevation" in the image;
- a second monitor (the primary one is served), the clipboard, audio and file transfer.

Status: the screen protocol, the host side, the agent's supervision and the key and button translation are covered by tests on Linux. The Windows calls themselves (GDI capture, SendInput, starting the server in the console session, the firewall rule) compile and vet for windows/amd64, 386 and arm64, and were run on Windows Server 2025 in the AWS lab: the server started in the console session, listened on the guest's address only, behind a firewall rule for the host only; the Screen tab showed the live desktop, mouse and keys (shifted ones too) reached Notepad, the host saved replay screenshots, the server stopped with the run, and after a reboot the host used the new password. Not tried there: UAC prompts, the lock screen, a resolution change. In that run the frames were raw pixels (1.9 MB for 800×600) and the first one took about 30 seconds through the tunnel; they are now compressed (see [How the frames travel](#the-screen-of-a-remote-guest)), which has been checked in a headless browser and not yet in the lab ([#45](https://github.com/anubhavg-icpl/cherry/issues/45)).

### A Linux desktop image

The Linux agent has no screen server of its own. For a Screen tab, build the image with a desktop session for the user the agent is installed for (it starts samples on `DISPLAY=:0` as the owner of `-home`) and a VNC server on that display. Cherry's host speaks to any server with RFB 3.7 or 3.8 and VNC Authentication; the recipe uses x11vnc, which needs an X11 session (not Wayland). The agent only reports the server's password, which it reads from a file.

Status: the pieces were checked (x11vnc 0.9.17 serving a framebuffer file with `-passwdfile`, grabbed by Cherry's host code in `TestHostGrabsAScreenshotFromARealX11vnc`; the script below against a stub `x11vnc`; the unit with `systemd-analyze verify`), and the image was then built and booted in the AWS lab from Ubuntu 24.04 (xfce4 4.18, lightdm 1.30.0, x11vnc 0.9.16): the session logs in at boot and x11vnc listens only on the guest's address (and IPv6 loopback). Package names are Debian and Ubuntu's.

1. Install a light desktop and the server, and have the user logged in at boot:

   ```sh
   sudo apt-get install -y xfce4 lightdm x11vnc
   sudo systemctl set-default graphical.target
   ```

   ```ini
   # /etc/lightdm/lightdm.conf.d/50-cherry.conf
   [Seat:*]
   autologin-user=<user>
   autologin-user-timeout=0
   ```

2. `/usr/local/bin/cherry-vnc` (mode 755), the server's launcher. It binds the guest's own address towards the host, never every interface, and fails (so systemd retries) until that address exists:

   ```sh
   #!/bin/sh
   set -eu
   host=10.77.2.10                   # the Cherry host's address in the guest subnet
   pwfile=/run/cherry/vnc-password   # tmpfs: gone at every boot, so no image carries a password
   if [ ! -s "$pwfile" ]; then
   	( umask 077; head -c 12 /dev/urandom | base64 | tr -d '/+=\n' | head -c 8 > "$pwfile" )
   fi
   ip=$(ip -4 -o route get "$host" | sed -n 's/.* src \([0-9.]*\).*/\1/p')
   [ -n "$ip" ] || { echo "no address towards $host" >&2; exit 1; }
   # -listen alone still leaves an IPv6 listener on every interface ([::]:5900):
   # Ubuntu's x11vnc is built with IPv6 on (-no6 turns that off) and its
   # LibVNCServer opens its own IPv6 socket, which only -listenv6 can pin.
   exec x11vnc -display :0 -auth "$HOME/.Xauthority" -forever -shared -noxdamage \
   	-rfbport 5900 -listen "$ip" -no6 -listenv6 ::1 -passwdfile "$pwfile"
   ```

3. `/etc/systemd/system/cherry-vnc.service`, then `sudo systemctl enable cherry-vnc`:

   ```ini
   [Unit]
   Description=VNC server for Cherry's Screen tab
   Wants=network-online.target
   After=display-manager.service network-online.target

   [Service]
   User=<user>
   RuntimeDirectory=cherry
   RuntimeDirectoryPreserve=yes
   ExecStart=/usr/local/bin/cherry-vnc
   Restart=always
   RestartSec=2

   [Install]
   WantedBy=graphical.target
   ```

4. Install the agent so that it reports that password:

   ```sh
   sudo ./cherry-agent install -host 10.77.2.10 -home /home/<user> -screen-password-file /run/cherry/vnc-password
   ```

The agent reads the first line of the file (1 to 64 printable characters, no spaces) when a run starts, retries until the file exists, and reports it to the host. The password is made once per boot, so a restart of x11vnc keeps the host's copy valid; every instance of the image gets its own. With your own VNC server, point `-screen-password-file` at a file whose first line is its password and bind the server to the guest's address, not to every interface.

### When there is no screen

The Screen tab says why instead of showing an empty canvas. The reasons and what to check:

| The tab says | Check |
|---|---|
| No analysis is running | start a run first |
| The run has no guest yet | the guest is up and its agent runs (the Run tab's "Guest agent last checked") |
| The guest has not reported a screen server | Windows: the agent was installed with `-screen`, and a user is logged on at the console (`agent.log` next to the installed agent, normally `C:\Program Files\Cherry\agent.log`, says `screen: not started` and why). Linux: `cherry-vnc` runs and the agent has `-screen-password-file` (`journalctl -u cherry-agent`) |
| Nothing is listening on the guest's screen port 5900 | the screen server is not running on the guest |
| The guest did not answer on port 5900 | the security group rule and the guest's firewall (see [The port rule](#the-port-rule)) |
| The guest's screen server refused the session password | its agent restarted the server with a new password; reload the tab in a few seconds. With your own VNC server: the file the agent reads is not the one the server uses |
| The guest's screen server offers no password authentication | the server runs without a password; Cherry never connects to one |
| The session's guest is outside the guest networks | `CHERRY_REMOTE_NET` does not contain the guest's address |

## Running a sample

Launch a fresh guest. Once its agent appears (the Run tab shows "Guest agent last checked"), submit the run from the UI and put the instance's address in **Guest address**. You can also use the API from the host:

```sh
curl -sS -F guest=10.77.2.20 -F os=win11 -F duration=120 -F offline=1 -F autorun=1 \
  -F "sample=@sample.zip" http://127.0.0.1:5006/api/run
```

When the run ends, terminate the instance. There is no revert, and a used guest must never take another run.
