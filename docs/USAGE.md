# Cherry Usage Guide

## Installation
Follow the steps in the [Getting Started Guide](GETSTARTED.md) to set up Cherry.

## The tabs

### Run
The Run tab has two parts.

**Run a sample** (left):
- Guest system: Windows 10, Windows 11, Linux (deb family) or Linux (rpm family). One VM per entry.
- Sample: a .zip archive. The guest agent extracts it to the guest's `Desktop\temp` folder (`~/Desktop/temp` on Linux, owned by the analyst and executable).
- Run length: 1, 2 (default), 5 or 10 minutes, or no limit. When the time is up Cherry stops the VM, exactly like Stop VM. While it runs, the header shows the time left and "+1 min" adds a minute (at most 30 minutes left at any time).
- Run sample: reverts to the clean snapshot, starts the VM and begins recording.
- Stop VM: powers the VM off and ends the session.
- Output: the result of the last action. After "Start VM for install" it shows the agent install command and a "Copy install command" button.

**Prepare the VM** (right), needed once per guest system, in order:
1. Create the VM: from an installer ISO path and the host IP on the VM network.
2. Start VM for install: install the OS, then run the shown command (Windows: administrator Command Prompt; Linux: a terminal, as a user who can sudo).
3. Save snapshot: every run starts from this state.

Notes:
- The snapshot is reverted when a run starts, not when you stop the VM.
- Only one VM runs at a time.
- The **Screen** tab is the VM's live display: click it to use the VM's mouse
  and keyboard (every key, Tab included, goes to the VM until you click
  outside it). "Ctrl+Alt+Del" sends that combination, which the browser
  cannot. It connects when you open the tab; Connect/Disconnect toggles it.
- Without the guest agent, Cherry still captures HTTP(S) and screenshots, but not processes, persistence or connections.

The header always says what is happening: which VM is running and when the guest agent last checked in, or which session you are replaying.

### Naming, tagging and deleting sessions
Pick a session in **Session** at the top and press **Edit…**. Give it a name (up to 100 characters) and tags separated by commas (letters, digits, `.`, `_` and `-`; stored lower-case); the picker then shows them. **Delete session** asks for a second click, then removes the session's events, labels and screenshots for good. The running session cannot be deleted: stop it first. Labels are kept in `db/sessions/<id>.meta.json`; the event log itself is never rewritten.

### Activity
At the top, the **verdict**: "Malicious activity", "Suspicious activity" or "No threats detected by the rules", with one reason per MITRE ATT&CK technique seen (for example `T1547.001 Registry Run Keys / Startup Folder: registry value upd = C:\x.exe`). It covers the cards shown, so in replay it follows the time slider. The rules are simple and explainable (`internal/analysis/attack.go`): treat the verdict as triage, and no tags as "not detected", not "clean".

Under the verdict: the sample's name and SHA-256, and **Download report (HTML)** / **Download JSON**. The HTML report is one file you can attach to a ticket: verdict, the sample's SHA-256, SHA-1 and MD5 (and those of every file in the zip), every card with all its details and tags, and the process tree. It contains no script and blocks every network fetch, so opening it is safe even though its contents come from the malware. The JSON has the same data (`cherry_report` is the format version). Both always cover the whole session, whatever the slider shows.

Cards that match a rule carry technique chips (hover for the name and the evidence; Details lists them under "MITRE ATT&CK").

Cards sit in lanes, newest first. Each card shows the time (seconds since the session started) and the key values. **Details** opens every value the guest sent; **Ask AI** asks the model for a verdict (see AI-Mode).

All values come from the sample's VM. Treat them as hostile; the UI shows them as plain text only.

- Processes: processes started in the VM. Card: process name, command line, parent. Details: process name, PID, path, parent process, parent PID, command line.
- Persistence: Windows registry values (see below), or on Linux autostart files ("Autostart file written"). Windows card: name and value; details: key path, name, full value. Linux card: file and the start of its content; details: file and content (long or binary files show a size and SHA-256 so any change is visible).
- Network: TCP connections to outside addresses (no content). The remote server is shown by IP address; the agent does not resolve names. Card: remote address, country (with flag; "N/A" when unknown), owning process. Details: local and remote address and port, country, TCP state, protocol, owning process and its PID.
- Files: files created, changed or deleted in the folders samples usually write to (Windows: Desktop, Downloads, Documents, AppData\Roaming, AppData\Local\Temp, ProgramData, Users\Public, Windows\Temp and Tasks; Linux: /tmp, /var/tmp, /dev/shm, the home folder, /usr/local and /opt; browser caches are skipped). The agent looks every 5 seconds, so a file that lives for less than that can be missed. Card: path, size, SHA-256. Files up to 32 MiB are copied to the host, and their card has **Download**: the file is saved as `<sha256>.bin` and is live malware, so open it only in an isolated analysis environment. At most 500 files and 512 MiB are kept per session.
- DNS: every name the VM looks up, to any resolver, over UDP or TCP, recorded on the host. Card: name, record type and result, the answers. Details: name, type, result, the guest address, protocol and every answer (under "Answers"). Microsoft and other OS noise domains are hidden, as in Network.
- HTTP: HTTP and decrypted HTTPS requests from the VM, captured by the host-side transparent MITM proxy (ports 80/443 only). Card: method, URL, start of the body. Details: URL, method, every request header (under "Headers"), and the body.
- Malware configuration: the settings a known malware family keeps inside its own file, read by the host (never run) from every PE file the run stores (the sample's files and the guest's drops) and, when YARA names the family, from the memory dumps. Only Remcos is read so far, and the reader has not yet been checked against a real sample. Card: family and the C2 servers (`host:port`, with TLS when the configuration says so). Details: the family, the file it came from (SHA-256), every C2 server, and the other settings (botnet name, mutex, persistence, keylogger and so on). A card scores nothing in the verdict (the YARA family rules do that). Its C2 hosts are listed in the IOCs tab and the STIX and MISP exports, marked "C2 server in the Remcos configuration", under the same public-address rules as every other indicator. A memory dump yields a configuration only when it kept the PE headers and the resource section, so a run can name Remcos and show no card.

#### Registry Notes
Cherry counts a registry change as "suspicious" if it matches one of the following registry paths:
- `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM:\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM:\SYSTEM\CurrentControlSet\Services`
- `HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon`
- `HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs`

#### Linux autostart files
The Linux agent reports a file when it appears or its content changes, in: cron (`/etc/crontab`, `/etc/cron.*`, user crontabs), systemd units (system and user, including `*.wants` links), `/etc/rc.local` and `/etc/init.d`, shell profiles and rc files (system-wide and per user), XDG autostart, `/etc/ld.so.preload` and `/etc/ld.so.conf.d`, `authorized_keys`, sudoers, udev rules, and apt/dnf hooks.

### Process tree
Every process started in the VM, indented under its parent, starting from explorer.exe on Windows, and on Linux from the user's `systemd --user` manager and console logins. Each row shows the name, the PID and the command line.

## Replay system
The Replay system allows you to record and replay the execution of a malware sample on the VM. This is useful for debugging and analysis, as you can see exactly what the malware did during its execution.

For now, when there's a lot of actions, the replay can be a bit slow.

### How to use the Replay system
Pick a recorded session (by date and time) in the "Session" list at the top; "Live" returns to the running VM. A time slider appears next to it.

Move the slider to go through the run. Activity and Process tree show everything recorded up to and including the selected second, and the Activity tab shows the VM screen captured at that time (one screenshot every 3 seconds, the first one as the run starts).

## AI-Mode

The AI-Mode allows you to get a summary of the behavior of one action (network/process/registry/http) captured from the VM.
To use the AI-Mode, click "Ask AI" on the card you want to check.

It gives:
- A verdict: "Malicious" or "Looks benign".
- A short explanation from the model.

### Installation of the AI-Mode

The AI-Mode requires a running Ollama instance.

Copy `.env.example` to `.env` and set MODEL=... (default: qwen2.5:14b). Set OLLAMA_URL to use a non-default Ollama endpoint (default: http://localhost:11434/v1).

You can find more information about Ollama [here](https://ollama.com/download).

### Some words about the AI-Mode

The model only sees the one card, not the whole session. Use it as a helper, not as a final verdict.

Sometimes, the model can send an invalid response, in this case, just try again. (You need a ~>8b model for better results).

## Roadmap
Planned work is tracked in the GitHub issues.
