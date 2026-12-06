// remcos.go: the configuration of Remcos (Breaking Security's "remote
// control" tool, widely abused as a RAT).
//
// NOT VERIFIED AGAINST A REAL REMCOS SAMPLE. Everything below is taken from
// published write-ups; the tests use configurations built to this format and
// one decrypted configuration as published (see remcos_test.go). A real
// sample needs the isolated lab (#39).
//
// The format, and who says so (each source quoted only for what its text,
// read as plain text, states; a screenshot or code listing a page shows only
// as an image was not relied on):
//
//  1. The configuration is a PE resource named "SETTINGS" (Elastic part 1:
//     "This name appears consistent across different versions"; shadowshell.io,
//     Fortinet (2.5.0 and 3.4.0), Morphisec, Jai Minton, phsarr), of type RCDATA,
//     resource type 10 (shadowshell.io: FindResourceA(..., "SETTINGS", 0xa);
//     Uptycs: "an RCDATA that stores data encrypted using RC4"; Qualys:
//     "RCData"). The name is matched without case, to be lenient.
//  2. Its bytes are key_len (one byte, so up to 255) | key (key_len bytes) |
//     RC4 ciphertext: shadowshell.io (key_len = data[0]; key = data[1:1+key_len];
//     the rest is encrypted), Morphisec (the four steps), Jai Minton, phsarr,
//     Fortinet (3.4.0) ("the first byte B1 is the size of the following RC4 key"),
//     which Elastic part 1 confirms for 4.9.3.
//  3. The plaintext is the fields joined by a five-byte delimiter. The
//     sources give two spellings, so both are accepted:
//     | 1E 1E 1F |  shadowshell.io's hex dump of a real 4.2.0 configuration
//     (7c1e1e1f7c). Fortinet (3.4.0) gives the same bytes for the fields of
//     the C2 packets of 3.4.0, not for the configuration;
//     | 1F 1E 1E |  Elastic part 1, for 4.9.3: "splitting it with the string
//     \x7c\x1f\x1e\x1e\x7c as a delimiter". It may be a typo for the first,
//     or a change between versions: not decided without a 4.9.3 sample.
//     Fortinet (2.5.0) only says the items "are split by hexadecimal
//     1E". NOT handled: with a lone 1E the field separator and the C2-entry
//     separator below cannot be told apart.
//  4. Fields are addressed by index. Index 0 is the C2 list: entries
//     "host:port:tls" (tls 0 or 1) separated, and in the real dump ended, by
//     1E. Elastic part 3: "domain:port:enable_tls" separated by "\x1e";
//     shadowshell.io: gdyhjjdhbvxgsfe.gotdns.ch:2718:1; phsarr (4.8.1 Pro):
//     ...home-webserver.de:37782:0. Uptycs (4.9.2 Pro) labels the third part
//     "password" but shows 1, so a third part that is not 0 or 1 is kept as
//     text and says nothing about TLS. The other indices are Elastic part 3's
//     table (4.9.3). shadowshell.io's table (4.2.0) agrees at 0x3-0x5, 0x8-0xa,
//     0xe, 0xf, 0x11, 0x14, 0x23, 0x27 and 0x30, and its dump holds
//     "RemoteHost" at 0x1 and a 32-hex string at 0x34, where Elastic puts the
//     botnet name and the license; 0x2 (connect interval) and 0xd (process
//     injection) are Elastic's alone. The two disagree about the TLS
//     certificate indices (0x36 vs 0x38), so those, and every index not used
//     below, are left alone.
//     Flags are one byte 00/01 in the 4.2.0 dump and the text "0"/"1" in
//     Fortinet (2.5.0)'s ("0" disable, "1" enable), so both are read. Some
//     strings are UTF-16LE (the install and log file names in the dump),
//     others one-byte text.
//  5. A "folder" field holds a number, not a path. Elastic part 3 maps 0
//     %Temp%, 1 the malware's own folder, 2 %SystemDrive%, 3 %WinDir%, 4
//     %WinDir%//SysWOW64, 5 %ProgramFiles%, 6 %AppData%, 7 %UserProfile%, 8
//     %ProgramData%; shadowshell.io (4.2.0) gives the same but 4 =
//     %WinDir%\System32 and no 1. ID 4 is therefore shown as both. The
//     number is ASCII ("8") or, once in the 4.2.0 dump (audio folder), a raw
//     byte. The install path is {parent}\{install directory}\{file name}:
//     Elastic's example %ProgramData%\Remcos\remcos.exe is what the 4.2.0
//     dump holds.
//
// Sources (vendor and researcher write-ups; no GPL decoder was read and
// nothing was ported from one):
//
//	https://www.elastic.co/security-labs/dissecting-remcos-rat-part-one
//	https://www.elastic.co/security-labs/dissecting-remcos-rat-part-three
//	https://shadowshell.io/remcos
//	https://www.fortinet.com/blog/threat-research/latest-remcos-rat-phishing
//	https://www.fortinet.com/blog/threat-research/new-variant-of-remcos-rat-observed-in-the-wild
//	https://blog.morphisec.com/remcos-trojan-analyzing-attack-chain
//	https://www.jaiminton.com/reverse-engineering/remcos
//	https://www.uptycs.com/blog/threat-research-report-team/remcos-rat-uac-0500-pipe-method
//	https://blog.qualys.com/vulnerabilities-threat-research/2025/05/15/fileless-execution-powershell-based-shellcode-loader-executes-remcos-rat
//	https://phsarr.github.io/posts/Remcos/
//
// Not done, on purpose: a decrypted copy of the configuration left in a
// process's heap is not searched for (Elastic part 1 says the plaintext is
// split into a vector of strings; whether the joined text survives is
// unknown), and packed samples whose resource is not intact are not read.
package malcfg

import (
	"bytes"
	"crypto/rc4"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

var remcos = Extractor{Family: "Remcos", Names: []string{"remcos"}, Extract: remcosExtract}

const (
	remcosResource  = "SETTINGS"
	remcosMinDelims = 8 // a real configuration has dozens of fields; RC4 garbage has none of the delimiter
	remcosEntrySep  = 0x1e
)

// remcosDelimiters: see point 3 above. Order is the preference when both occur.
var remcosDelimiters = [][]byte{
	{'|', 0x1e, 0x1e, 0x1f, '|'},
	{'|', 0x1f, 0x1e, 0x1e, '|'},
}

// Field indices: see point 4 above.
const (
	fC2          = 0x0
	fBotnet      = 0x1
	fInterval    = 0x2
	fInstall     = 0x3
	fRunHKCU     = 0x4
	fRunHKLM     = 0x5
	fPolicies    = 0x8 // HKLM\...\Policies\Explorer\Run
	fInstallDir  = 0x9 // a folder number
	fInstallFile = 0xa
	fInject      = 0xd
	fMutex       = 0xe
	fKeylogMode  = 0xf
	fKeylogFile  = 0x11
	fScreenshots = 0x14
	fAudio       = 0x23
	fDisableUAC  = 0x27
	fInstallSub  = 0x30
	fLicense     = 0x34
)

var remcosFolders = []string{`%Temp%`, "the sample's own folder", `%SystemDrive%`, `%WinDir%`,
	`%WinDir%\System32 (or SysWOW64)`, `%ProgramFiles%`, `%AppData%`, `%UserProfile%`, `%ProgramData%`}

var remcosKeyloggerModes = []string{"off", "all windows", "specific windows"}

func remcosExtract(data []byte, deep bool) []Config {
	var bases []int
	switch {
	case deep:
		bases = imageBases(data)
	case peHeaderAt(data, 0):
		bases = []int{0}
	}
	var out []Config
	seen := map[string]bool{}
	for _, base := range bases {
		im, ok := parseImage(data, base)
		if !ok {
			continue
		}
		im.blobs(data, remcosResource, deep, func(blob []byte, how string) bool {
			cfg, ok := decodeSettings(blob)
			if !ok {
				return false
			}
			cfg.Source = remcosSource(base, how)
			// The same image twice in one dump (a loader's copy and the
			// mapped one) is one configuration.
			k, _ := json.Marshal([2]any{cfg.C2, cfg.Fields})
			if !seen[string(k)] {
				seen[string(k)] = true
				out = append(out, cfg)
			}
			return true
		})
		if len(out) >= maxConfigs {
			break
		}
	}
	return out
}

func remcosSource(base int, how string) string {
	if base == 0 && how == howFile {
		return "SETTINGS resource of the PE file"
	}
	return fmt.Sprintf("SETTINGS resource of the PE image at offset 0x%x of the content (%s)", base, how)
}

// decodeSettings turns a SETTINGS resource into a configuration. ok is false
// unless the RC4 plaintext carries the field delimiter: with a wrong key, or
// a resource that is not Remcos', the plaintext is noise, and that is the only
// test that tells a configuration from garbage.
func decodeSettings(blob []byte) (Config, bool) {
	if len(blob) < 3 {
		return Config{}, false
	}
	n := int(blob[0])
	if n == 0 || 1+n >= len(blob) {
		return Config{}, false
	}
	key, ct := blob[1:1+n], blob[1+n:]
	c, err := rc4.NewCipher(key)
	if err != nil {
		return Config{}, false
	}
	plain := make([]byte, len(ct))
	c.XORKeyStream(plain, ct)
	return parseRemcos(plain, key)
}

func parseRemcos(plain, key []byte) (Config, bool) {
	var fields [][]byte
	for _, d := range remcosDelimiters {
		if bytes.Count(plain, d) >= remcosMinDelims {
			fields = bytes.SplitN(plain, d, maxFields+1)
			break
		}
	}
	if fields == nil {
		return Config{}, false
	}
	fields = fields[:min(len(fields), maxFields)]
	get := func(i int) []byte {
		if i < len(fields) {
			return fields[i]
		}
		return nil
	}
	cfg := Config{C2: parseC2(get(fC2))}
	add := func(k, v string) {
		if v != "" {
			cfg.Fields = append(cfg.Fields, Field{Key: k, Value: v})
		}
	}
	yesNo := func(k string, i int) {
		if on, ok := flag(get(i)); ok {
			add(k, map[bool]string{true: "yes", false: "no"}[on])
		}
	}
	add("Botnet name", show(get(fBotnet)))
	add("Mutex", show(get(fMutex)))
	add("License", show(get(fLicense)))
	if n, ok := number(get(fInterval)); ok {
		add("Connect interval", strconv.Itoa(n)+" s")
	}
	if on, ok := flag(get(fInstall)); ok {
		v := "no"
		if on {
			v = "yes"
			if p := installPath(get(fInstallDir), get(fInstallSub), get(fInstallFile)); p != "" {
				v += ", as " + p
			}
		}
		add("Install", v)
	}
	var runs []string
	known := false
	for _, p := range []struct {
		i    int
		name string
	}{{fRunHKCU, `HKCU Run`}, {fRunHKLM, `HKLM Run`}, {fPolicies, `HKLM Policies\Explorer\Run`}} {
		if on, ok := flag(get(p.i)); ok {
			known = true
			if on {
				runs = append(runs, p.name)
			}
		}
	}
	if known {
		add("Persistence", orNone(strings.Join(runs, ", ")))
	}
	yesNo("Process injection", fInject)
	if m, ok := number(get(fKeylogMode)); ok {
		v := strconv.Itoa(m)
		if m < len(remcosKeyloggerModes) {
			v = remcosKeyloggerModes[m]
		}
		if f := show(get(fKeylogFile)); m != 0 && f != "" {
			v += ", log file " + f
		}
		add("Keylogger", v)
	}
	yesNo("Screenshots", fScreenshots)
	yesNo("Audio recording", fAudio)
	yesNo("Disables UAC", fDisableUAC)
	add("RC4 key (hex)", hex.EncodeToString(key))
	return cfg, true
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// parseC2 reads the C2 list: entries ended or separated by 0x1e.
func parseC2(list []byte) []Endpoint {
	var out []Endpoint
	for _, ent := range bytes.Split(list, []byte{remcosEntrySep}) {
		if len(out) == maxC2 {
			break
		}
		s, printable := showOK(ent)
		if s == "" {
			continue
		}
		// Host is set only when the whole "host:port" part parses: it is what
		// export.Collect turns into an indicator, and a half-valid entry
		// stays visible in Raw without becoming one.
		e := Endpoint{Raw: s}
		if parts := strings.Split(s, ":"); printable && len(parts) >= 2 && len(parts) <= 3 && validHost(parts[0]) {
			if p, err := strconv.Atoi(parts[1]); err == nil && p >= 1 && p <= 65535 {
				e.Host, e.Port = parts[0], p
				if len(parts) == 3 && (parts[2] == "0" || parts[2] == "1") {
					tls := parts[2] == "1"
					e.TLS = &tls
				}
			}
		}
		out = append(out, e)
	}
	return out
}

// validHost: a name or IPv4 address as a C2 list would hold. Anything else
// stays in Raw and is never taken for an indicator.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func installPath(folder, dir, file []byte) string {
	var parts []string
	if n, ok := number(folder); ok {
		if n < len(remcosFolders) {
			parts = append(parts, remcosFolders[n])
		} else {
			parts = append(parts, "folder #"+strconv.Itoa(n))
		}
	}
	for _, b := range [][]byte{dir, file} {
		if s := show(b); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, `\`)
}

// flag reads a boolean: one byte, 00/01 or the text 0/1.
func flag(b []byte) (on, ok bool) {
	if len(b) == 1 {
		switch b[0] {
		case 0, '0':
			return false, true
		case 1, '1':
			return true, true
		}
	}
	return false, false
}

// number reads a small integer: decimal text, or (the 4.2.0 dump has it for
// one folder field) a single byte.
func number(b []byte) (int, bool) {
	if len(b) == 1 && b[0] < 0x20 {
		return int(b[0]), true
	}
	if len(b) == 0 || len(b) > 6 {
		return 0, false
	}
	n, err := strconv.Atoi(string(b))
	return n, err == nil && n >= 0
}

// showOK returns a configuration string as displayable text. Anything not
// printable (controls, invalid UTF-8, bidi overrides: IsGraphic excludes
// them) comes back as "hex:..." with ok false, so that nothing the sample
// chose can reach a card, an event or an export raw.
func showOK(b []byte) (string, bool) {
	s, ok := decodeText(b)
	if ok {
		for _, r := range s {
			if !unicode.IsGraphic(r) {
				ok = false
				break
			}
		}
	}
	if !ok {
		return "hex:" + hex.EncodeToString(b[:min(len(b), 64)]), false
	}
	if r := []rune(s); len(r) > maxText {
		s = string(r[:maxText])
	}
	return s, true
}

func show(b []byte) string {
	if len(bytes.Trim(b, "\x00")) == 0 {
		return ""
	}
	s, _ := showOK(b)
	return s
}

// decodeText: Remcos stores some strings as UTF-16LE (even length, every
// odd byte zero for ASCII text) and others as one-byte text; both may end
// in NULs.
func decodeText(b []byte) (string, bool) {
	if len(b) >= 2 && len(b)%2 == 0 {
		wide := true
		for i := 1; i < len(b); i += 2 {
			if b[i] != 0 {
				wide = false
				break
			}
		}
		if wide {
			u := make([]uint16, len(b)/2)
			for i := range u {
				u[i] = uint16(b[2*i]) // the high byte is zero
			}
			return strings.TrimRight(string(utf16.Decode(u)), "\x00"), true
		}
	}
	return strings.TrimRight(string(b), "\x00"), utf8.Valid(b)
}
