// attack.go: MITRE ATT&CK tags per card and an overall session verdict (#20).
//
// The rules are deliberately simple, explainable string matches on what the
// guest reported; every tag carries the evidence that triggered it, and the
// verdict lists those reasons, so the analyst can check each one. They are a
// triage aid, not a detection engine: absence of tags is not "clean".
//
// Technique IDs and names are from MITRE ATT&CK Enterprise
// (https://attack.mitre.org/techniques/enterprise/). Change a name here only
// to follow ATT&CK; the UI shows ID and name verbatim.
//
// Verdict: each distinct technique counts once with its weight; the score
// thresholds are scoreMalicious / scoreSuspicious. Weights follow how rarely
// benign software does the thing during a short run: persistence, defence
// evasion and recovery inhibition are heavy; plain script execution is light.
package analysis

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Tag is one ATT&CK technique on a card, with the evidence for it.
type Tag struct {
	ID   string `json:"id"`   // "T1547.001"
	Name string `json:"name"` // "Registry Run Keys / Startup Folder"
	Why  string `json:"why"`  // the matched evidence, shown to the analyst
}

// Verdict is the session-level triage result.
type Verdict struct {
	Level   string   `json:"level"` // "malicious" | "suspicious" | "none"
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"` // one per technique, heaviest first
}

type technique struct {
	id, name string
	weight   int
}

var (
	tRunKey     = technique{"T1547.001", "Registry Run Keys / Startup Folder", 3}
	tWinlogon   = technique{"T1547.004", "Winlogon Helper DLL", 3}
	tWinService = technique{"T1543.003", "Windows Service", 3}
	tAppInit    = technique{"T1546.010", "AppInit DLLs", 3}
	tCron       = technique{"T1053.003", "Cron", 3}
	tSchTask    = technique{"T1053.005", "Scheduled Task", 3}
	tSystemd    = technique{"T1543.002", "Systemd Service", 3}
	tRCScripts  = technique{"T1037.004", "RC Scripts", 3}
	tShellCfg   = technique{"T1546.004", "Unix Shell Configuration Modification", 3}
	tXDG        = technique{"T1547.013", "XDG Autostart Entries", 3}
	tPreload    = technique{"T1574.006", "Dynamic Linker Hijacking", 3}
	tSSHKeys    = technique{"T1098.004", "SSH Authorized Keys", 3}
	tSudo       = technique{"T1548.003", "Sudo and Sudo Caching", 3}
	tUdev       = technique{"T1546.017", "Udev Rules", 3}
	tPkgHook    = technique{"T1546.016", "Installer Packages", 3}
	tPowerShell = technique{"T1059.001", "PowerShell", 1}
	tCmd        = technique{"T1059.003", "Windows Command Shell", 1}
	tUnixShell  = technique{"T1059.004", "Unix Shell", 1}
	tVBS        = technique{"T1059.005", "Visual Basic", 1}
	tObfusc     = technique{"T1027", "Obfuscated Files or Information", 3}
	tDecode     = technique{"T1140", "Deobfuscate/Decode Files or Information", 2}
	tMshta      = technique{"T1218.005", "Mshta", 3}
	tRegsvr32   = technique{"T1218.010", "Regsvr32", 3}
	tRundll32   = technique{"T1218.011", "Rundll32", 2}
	tInhibit    = technique{"T1490", "Inhibit System Recovery", 5}
	// ATT&CK v20 revoked T1070.001 and T1562.004 for these (their
	// revoked-by records); matrix_test.go fails on the next such move.
	tClearLogs  = technique{"T1685.005", "Clear Windows Event Logs", 4}
	tClearHist  = technique{"T1070.003", "Clear Command History", 3}
	tFirewall   = technique{"T1686", "Disable or Modify System Firewall", 3}
	tNewUser    = technique{"T1136.001", "Local Account", 3}
	tSysInfo    = technique{"T1082", "System Information Discovery", 1}
	tOwner      = technique{"T1033", "System Owner/User Discovery", 1}
	tIngress    = technique{"T1105", "Ingress Tool Transfer", 2}
	tNonStdPort = technique{"T1571", "Non-Standard Port", 2}
	tDNSC2      = technique{"T1071.004", "Application Layer Protocol: DNS", 2}
	// T1685 is v20's successor to the revoked T1562.001 (its revoked-by record).
	tDisableAV = technique{"T1685", "Disable or Modify Tools", 4}
	tHollow    = technique{"T1055.012", "Process Hollowing", 3}
	tWebC2     = technique{"T1071.001", "Web Protocols", 2}
	// A POST to a profile/channel page is a stealer fetching its C2 from a
	// dead drop (Vidar, lab run 96899e2c...: 234 POSTs each to
	// steamcommunity.com/profiles/<id>/gate and telegram.me/<name>/gate).
	// People GET those pages, so a GET is tagged with the parent technique
	// at a suspicious-only weight (weights are per ATT&CK ID: verdictOf).
	tDeadDrop    = technique{"T1102.001", "Dead Drop Resolver", 5}
	tDeadDropGet = technique{"T1102", "Web Service", 3}
	// Packer hints from the host's static look at the submitted file
	// (static.go). 2: suspicious alone, never malicious alone, since
	// installers and legitimate tools ship packed too.
	tPacking = technique{"T1027.002", "Software Packing", 2}
	// Linux loaders and stagers (stager.go, #43), which a family rule never
	// names while the payload is missing. Each weight is the one that moves a
	// loader's verdict, and weights are per ATT&CK ID (weights below), so a
	// rule that needs another weight than its ID's takes the parent ID:
	// tBeacon is T1071, not T1071.001, because tWebC2 holds that weight and
	// four lab runs carry it (their scores would move).
	//   tPermMod 3: with T1105's 2, a file fetched, made executable and run is malicious
	//   tMasquerade 3: suspicious alone; with a T1571 connection (2), malicious
	//   tBeacon 3: the same: a bot's beacon plus its odd-port connection
	tPermMod    = technique{"T1222.002", "Linux and Mac Permissions", 3}
	tMasquerade = technique{"T1036.005", "Match Legitimate Resource Name or Location", 3}
	tBeacon     = technique{"T1071", "Application Layer Protocol", 3}
)

const (
	scoreMalicious  = 5
	scoreSuspicious = 2
)

func (t technique) tag(why string) Tag { return Tag{ID: t.id, Name: t.name, Why: why} }

// cmdRule matches a lower-cased command line.
type cmdRule struct {
	re *regexp.Regexp
	t  technique
}

// osShellParents run `sh -c` for the guest OS itself: cron's debian-sa1
// job and acpid's power-button script tagged T1059.004 on every Ubuntu lab
// run. A sample that schedules itself is still caught where it writes the
// job (crontab, /etc/cron.d, systemd units: T1053.003, T1543.002).
var osShellParents = map[string]bool{
	"cron": true, "anacron": true, "atd": true, "run-parts": true, "systemd": true, "acpid": true,
}

// windowsOwnDLL: rundll32 loading a DLL from the Windows directory (or by
// bare name, which resolves there) with no script or URL in the arguments is
// Windows running its own tasks: svchost's `rundll32 PcaSvc.dll,
// PcaPatchSdbTask` tagged T1218.011 on a lab run. The abuse ATT&CK
// describes is a DLL the attacker supplies, or mshtml/url.dll fed a script
// or URL, and those still tag. cmd is already lower-case.
func windowsOwnDLL(cmd string) bool {
	i := strings.Index(cmd, "rundll32")
	if i < 0 {
		return false
	}
	rest := strings.TrimLeft(cmd[i+len("rundll32"):], `.exe"' `)
	if strings.Contains(rest, "javascript:") || strings.Contains(rest, "vbscript:") ||
		strings.Contains(rest, "http:") || strings.Contains(rest, "https:") || strings.Contains(rest, `\\`) {
		return false
	}
	dll := strings.Trim(strings.SplitN(rest, ",", 2)[0], `"' `)
	if dll == "" {
		return false
	}
	if !strings.ContainsAny(dll, `\/`) {
		return true
	}
	return strings.HasPrefix(dll, `c:\windows\`) && !strings.Contains(dll, `\temp\`)
}

// deadDropURL: public profile and channel pages stealers read their C2
// address from (Steam profiles, Telegram channels: Vidar in the lab).
var deadDropURL = regexp.MustCompile(`^https?://(www\.)?(steamcommunity\.com/(profiles|id)/[^/?#]+|(telegram\.me|t\.me)/[a-z0-9_]{4,})`)

var cmdRules = []cmdRule{
	{regexp.MustCompile(`\bpowershell(\.exe)?\b|\bpwsh\b`), tPowerShell},
	{regexp.MustCompile(`\s-e(nc(odedcommand)?)?\s+[a-z0-9+/=]{16,}`), tObfusc},
	{regexp.MustCompile(`(^|[\\/\s"])cmd(\.exe)?["\s]+/[ck]\b`), tCmd},
	{regexp.MustCompile(`(^|[/\s])(ba|z|da)?sh\s+-c\b`), tUnixShell},
	{regexp.MustCompile(`\b[wc]script(\.exe)?\b`), tVBS},
	{regexp.MustCompile(`\bmshta(\.exe)?\b`), tMshta},
	{regexp.MustCompile(`\bregsvr32(\.exe)?\b.*\s/i:`), tRegsvr32},
	{regexp.MustCompile(`\brundll32(\.exe)?\b`), tRundll32},
	{regexp.MustCompile(`\bcertutil(\.exe)?\b.*-(urlcache|decode)`), tDecode},
	{regexp.MustCompile(`\bbase64\s+(-d|--decode)\b`), tDecode},
	{regexp.MustCompile(`\bschtasks(\.exe)?\b.*\s/create\b`), tSchTask},
	{regexp.MustCompile(`\bcrontab\b`), tCron},
	{regexp.MustCompile(`\bvssadmin(\.exe)?\b.*\bdelete\s+shadows\b|\bwmic\b.*shadowcopy\s+delete|\bbcdedit\b.*recoveryenabled\s+no|\bwbadmin\b.*delete\s+catalog`), tInhibit},
	{regexp.MustCompile(`\bwevtutil(\.exe)?\b.*\s(cl|clear-log)\b`), tClearLogs},
	{regexp.MustCompile(`\bhistory\s+-c\b|\.bash_history`), tClearHist},
	{regexp.MustCompile(`\bnetsh\b.*\b(firewall|advfirewall)\b.*\b(off|disable)\b|\biptables\s+-f\b|\bufw\s+disable\b|\bsetenforce\s+0\b`), tFirewall},
	{regexp.MustCompile(`\bnet(\.exe)?\s+user\b.*\s/add\b|\buseradd\b|\badduser\b`), tNewUser},
	// Defender exclusions/switch-offs: RemcosRAT (5b0248d1...) ran powershell
	// Add-MpPreference -ExclusionPath <its own path>. Remove- undoes one: not tagged.
	{regexp.MustCompile(`\b(add|set)-mppreference\b.*\s-(exclusion\w*|disable\w+)\b`), tDisableAV},
	{regexp.MustCompile(`\bsysteminfo\b|\buname\s+-a\b|\bhostnamectl\b`), tSysInfo},
	{regexp.MustCompile(`\bwhoami\b`), tOwner},
	// A download piped into a shell, also behind sudo, by the shell's path
	// (`| /bin/sh`) or as a busybox applet. Fetch-then-run through a file is
	// stager.go's downloadAndRun.
	{regexp.MustCompile(`\b(curl|wget)\b.*\|\s*(sudo\s+(-\S+\s+)*)?(\S*/|busybox\s+)?(ba|z|da)?sh\b|\binvoke-webrequest\b|\biwr\b.*http|\bbitsadmin\b.*\/transfer`), tIngress},
}

// regKey maps a Windows key path (lower-cased) to a technique.
var regKeys = []struct {
	sub string
	t   technique
}{
	{`\currentversion\runonce`, tRunKey},
	{`\currentversion\run`, tRunKey},
	{`\currentcontrolset\services`, tWinService},
	{`\currentversion\winlogon`, tWinlogon},
	{`\currentversion\windows`, tAppInit},
}

// autostartFiles maps a Linux autostart path prefix to a technique; first match wins.
var autostartFiles = []struct {
	prefix string
	t      technique
}{
	{"/etc/cron", tCron}, {"/etc/anacrontab", tCron}, {"/var/spool/cron/", tCron},
	{"/etc/systemd/", tSystemd}, {"/.config/systemd/", tSystemd},
	{"/etc/rc.local", tRCScripts}, {"/etc/init.d/", tRCScripts},
	{"/etc/xdg/autostart/", tXDG}, {"/.config/autostart/", tXDG},
	{"/etc/ld.so.", tPreload},
	{"/.ssh/authorized_keys", tSSHKeys},
	{"/etc/sudoers", tSudo},
	{"/etc/udev/rules.d/", tUdev},
	{"/etc/apt/apt.conf.d/", tPkgHook}, {"/etc/dnf/plugins/", tPkgHook},
	{"/etc/profile", tShellCfg}, {"/etc/bash", tShellCfg}, {"/etc/environment", tShellCfg}, {"/etc/zsh/", tShellCfg},
	{"/.bashrc", tShellCfg}, {"/.profile", tShellCfg}, {"/.bash_profile", tShellCfg}, {"/.bash_login", tShellCfg}, {"/.zshrc", tShellCfg},
}

// commonPorts are not "non-standard" for T1571.
var commonPorts = map[string]bool{"80": true, "443": true, "53": true, "853": true, "123": true, "8080": true, "8443": true}

// userDirs are the writable places a dropped sample runs from; a program
// that re-starts itself from Program Files (Edge's setup.exe does, every run)
// is an installer, not a hollowing loader.
var userDirs = []string{`\users\`, `\programdata\`, `\windows\temp\`}

// splitCmd splits a Windows command line into its image and the rest.
// An unquoted image path with spaces splits early: that only yields
// arguments, so the argument-less rule below misses rather than misfires.
func splitCmd(cmd string) (image, args string) {
	cmd = strings.TrimSpace(cmd)
	if strings.HasPrefix(cmd, `"`) {
		if i := strings.IndexByte(cmd[1:], '"'); i >= 0 {
			return cmd[1 : i+1], strings.TrimSpace(cmd[i+2:])
		}
		return strings.Trim(cmd, `"`), ""
	}
	if i := strings.IndexByte(cmd, ' '); i >= 0 {
		return cmd[:i], strings.TrimSpace(cmd[i+1:])
	}
	return cmd, ""
}

// hollowShell is the T1055.012 evidence for a process started with no
// arguments from a user directory as a copy of its parent: what AsyncRAT
// (091a5389...) and RemcosRAT (5b0248d1...) did in the lab, and Azorult's
// "new suspended process of itself" in ATT&CK (S0344). Chromium/Electron
// and OneDrive children of the same name always carry arguments. No command
// line (the agent sends none for some processes) means unknown, not
// argument-less.
func hollowShell(o obj) string {
	image, args := splitCmd(o.get("CommandLine"))
	if image == "" || args != "" {
		return ""
	}
	low := strings.ToLower(image)
	name := o.get("ProcessName")
	if name == "" || !strings.EqualFold(name, o.get("ParentProcessName")) || !strings.Contains(low, `:\`) {
		return ""
	}
	for _, d := range userDirs {
		if strings.Contains(low, d) {
			return fmt.Sprintf("argument-less copy of its parent %s (PID %s): %s", name, o.get("ParentProcessId"), image)
		}
	}
	return ""
}

func hasHeader(hs obj, name string) bool {
	for _, h := range hs {
		if strings.EqualFold(h.k, name) {
			return true
		}
	}
	return false
}

// toolExt marks a downloaded tool or script for T1105.
var toolExt = regexp.MustCompile(`\.(exe|dll|scr|ps1|bat|vbs|hta|js|jar|msi|sh|elf|bin|py|so|deb|rpm)(\?|$)`)

// tagsFor returns the techniques one event shows.
func tagsFor(kind string, o obj) []Tag {
	var out []Tag
	switch kind {
	case "proc":
		cmd := strings.ToLower(o.get("CommandLine"))
		if cmd == "" {
			cmd = strings.ToLower(o.get("ProcessName"))
		}
		osJob := osShellParents[strings.ToLower(o.get("ParentProcessName"))]
		for _, r := range cmdRules {
			if r.t == tUnixShell && osJob || r.t == tRundll32 && windowsOwnDLL(cmd) {
				continue
			}
			if m := r.re.FindString(cmd); m != "" {
				out = append(out, r.t.tag("command line: "+strings.TrimSpace(trunc(m, 60))))
			}
		}
		if why := hollowShell(o); why != "" {
			out = append(out, tHollow.tag(why))
		}
		out = append(out, procStagerTags(o, out)...)
	case "reg":
		path := strings.ToLower(o.get("PSPath"))
		if strings.HasPrefix(path, "/") {
			full := path + strings.ToLower(o.get("Name"))
			for _, f := range autostartFiles {
				if strings.Contains(full, f.prefix) {
					out = append(out, f.t.tag("file written: "+path+o.get("Name")))
					break
				}
			}
			break
		}
		for _, k := range regKeys {
			if strings.Contains(path, k.sub) {
				if k.t == tAppInit && !strings.EqualFold(o.get("Name"), "AppInit_DLLs") {
					continue
				}
				out = append(out, k.t.tag(fmt.Sprintf("registry value %s = %s", o.get("Name"), trunc(o.get("Value"), 60))))
				break
			}
		}
	case "net":
		if p := o.get("RemotePort"); p != "" && !commonPorts[p] {
			out = append(out, tNonStdPort.tag(fmt.Sprintf("connection to %s:%s", o.get("RemoteAddress"), p)))
		}
	case "httpdump":
		if u := strings.ToLower(o.get("Url")); toolExt.MatchString(u) {
			out = append(out, tIngress.tag("download: "+trunc(o.get("Url"), 80)))
		}
		if deadDropURL.MatchString(strings.ToLower(o.get("Url"))) {
			why := "dead-drop page: " + trunc(o.get("Method")+" "+o.get("Url"), 80)
			if strings.EqualFold(o.get("Method"), "POST") {
				out = append(out, tDeadDrop.tag(why))
			} else {
				out = append(out, tDeadDropGet.tag(why))
			}
		}
		// Browsers, PowerShell, NCSI and Windows Update all send a
		// User-Agent; njRAT (21e1cfa0...) was the only lab run whose requests
		// had none. A request recorded without headers proves nothing.
		if hs, ok := parseObj(o.raw("Headers")); ok && len(hs) > 0 && !hasHeader(hs, "User-Agent") {
			out = append(out, tWebC2.tag("request without a User-Agent: "+trunc(o.get("Method")+" "+o.get("Url"), 80)))
		}
		if why := botBeacon(o); why != "" {
			out = append(out, tBeacon.tag(why))
		}
	case "file":
		if a := o.get("Action"); a != "created" && a != "modified" {
			break
		}
		p := strings.ToLower(strings.ReplaceAll(o.get("Path"), "\\", "/"))
		switch {
		case strings.Contains(p, "/start menu/programs/startup/"):
			out = append(out, tRunKey.tag("file written: "+o.get("Path")))
		case strings.Contains(p, "/windows/tasks/") || strings.Contains(p, "/windows/system32/tasks/"):
			out = append(out, tSchTask.tag("file written: "+o.get("Path")))
		case strings.HasPrefix(p, "/"):
			for _, f := range autostartFiles {
				if strings.Contains(p, f.prefix) {
					out = append(out, f.t.tag("file written: "+o.get("Path")))
					break
				}
			}
		}
	case "dns":
		name := o.get("Name")
		long := false
		for _, l := range strings.Split(name, ".") {
			if len(l) >= 40 {
				long = true
			}
		}
		if o.get("Type") == "TXT" || long {
			out = append(out, tDNSC2.tag(fmt.Sprintf("%s lookup of %s", o.get("Type"), trunc(name, 80))))
		}
	}
	return out
}

// distinctTags returns each technique once (the first card's evidence for
// it), heaviest first, then by ID. verdictOf and the process tree's marks
// (proctags.go) share it so a process is scored exactly like a session.
func distinctTags(lanes ...[]Card) []Tag {
	seen := map[string]bool{}
	var out []Tag
	for _, cards := range lanes {
		for _, c := range cards {
			for _, t := range c.Tags {
				if !seen[t.ID] {
					seen[t.ID] = true
					out = append(out, t)
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if wi, wj := weightOf(out[i].ID), weightOf(out[j].ID); wi != wj {
			return wi > wj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// verdictOf scores the distinct techniques over every card.
func verdictOf(lanes ...[]Card) Verdict {
	v := Verdict{Level: "none", Reasons: []string{}}
	for _, t := range distinctTags(lanes...) {
		v.Score += weightOf(t.ID)
		v.Reasons = append(v.Reasons, t.ID+" "+t.Name+": "+t.Why)
	}
	v.Level = levelOf(v.Score)
	return v
}

func levelOf(score int) string {
	switch {
	case score >= scoreMalicious:
		return "malicious"
	case score >= scoreSuspicious:
		return "suspicious"
	}
	return "none"
}

var weights = func() map[string]int {
	m := map[string]int{}
	for _, t := range []technique{tRunKey, tWinlogon, tWinService, tAppInit, tCron, tSchTask, tSystemd, tRCScripts,
		tShellCfg, tXDG, tPreload, tSSHKeys, tSudo, tUdev, tPkgHook, tPowerShell, tCmd, tUnixShell, tVBS, tObfusc,
		tDecode, tMshta, tRegsvr32, tRundll32, tInhibit, tClearLogs, tClearHist, tFirewall, tNewUser, tSysInfo,
		tOwner, tIngress, tNonStdPort, tDNSC2, tDisableAV, tHollow, tWebC2, tDeadDrop, tDeadDropGet, tPacking,
		tPermMod, tMasquerade, tBeacon} {
		m[t.id] = t.weight
	}
	return m
}()

func weightOf(id string) int { return weights[id] }
