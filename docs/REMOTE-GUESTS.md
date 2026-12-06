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
| Screen tab and screenshots | yes | no (there is no VNC) |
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

3. The UI listens on 127.0.0.1:5006 only. Reach it through an SSH tunnel:

   ```sh
   ssh -N -L 127.0.0.1:5006:127.0.0.1:5006 user@<host>
   ```

## The guest image

Build one image per guest system and launch a fresh instance from it for every run.

- **Windows:** install the agent from an administrator prompt with `cherry-agent.exe install -host 10.77.2.10 -home C:\Users\<user>`. Then prepare the image:
  - enable autologon for that user, so the sample runs in a real desktop session;
  - remove Defender, which would delete the sample;
  - disable Windows Update;
  - point DNS at the host on every boot, because new instances get new network adapters. For example, a startup scheduled task running `Get-NetAdapter | Set-DnsClientServerAddress -ServerAddresses 10.77.2.10`.
- **Linux (systemd):** install the agent with `sudo ./cherry-agent install -host 10.77.2.10 -home /home/<user>`. Then prepare the image:
  - point DNS at the host;
  - match network interfaces by name, not MAC address, because clones get new MACs. On Ubuntu that's a netplan `match: {name: "en*"}`;
  - disable cloud-init (`/etc/cloud/cloud-init.disabled`), which would otherwise wait for the metadata service that guests can't reach.

Check the agent hash after installing (`Get-FileHash` or `sha256sum`) against the one you built.

## Running a sample

Launch a fresh guest. Once its agent appears (the Run tab shows "Guest agent last checked"), submit the run from the UI and put the instance's address in **Guest address**. You can also use the API from the host:

```sh
curl -sS -F guest=10.77.2.20 -F os=win11 -F duration=120 -F offline=1 -F autorun=1 \
  -F "sample=@sample.zip" http://127.0.0.1:5006/api/run
```

When the run ends, terminate the instance. There is no revert, and a used guest must never take another run.
