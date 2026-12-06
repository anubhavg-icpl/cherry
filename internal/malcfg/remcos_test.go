package malcfg

import (
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
	"unicode"
)

func boolp(b bool) *bool { return &b }

// wantC2 is testConfig's C2 list as the extractor must return it.
var wantC2 = []Endpoint{
	{Host: "203.0.113.7", Port: 2404, TLS: boolp(true), Raw: "203.0.113.7:2404:1"},
	{Host: "c2.example.net", Port: 2405, TLS: boolp(false), Raw: "c2.example.net:2405:0"},
}

func TestExtractsConfigFromSyntheticPE(t *testing.T) {
	for _, tc := range []struct {
		name string
		is64 bool
	}{{"PE32", false}, {"PE32+", true}} {
		t.Run(tc.name, func(t *testing.T) {
			pe := remcosPE(tc.is64, testBlob(t))
			got := remcosExtract(pe.File, false)
			if len(got) != 1 {
				t.Fatalf("configurations = %d, want 1", len(got))
			}
			c := got[0]
			if !reflect.DeepEqual(c.C2, wantC2) {
				t.Errorf("C2 = %+v, want %+v", c.C2, wantC2)
			}
			for k, want := range map[string]string{
				"Botnet name":       "TestBotnet",
				"Mutex":             "Rmc-TEST01",
				"License":           "0123456789ABCDEF0123456789ABCDEF",
				"Connect interval":  "5 s",
				"Install":           `yes, as %ProgramData%\Remcos\remcos.exe`,
				"Persistence":       `HKCU Run, HKLM Policies\Explorer\Run`,
				"Process injection": "no",
				"Keylogger":         "specific windows, log file logs.dat",
				"Screenshots":       "yes",
				"Audio recording":   "no",
				"Disables UAC":      "yes",
				"RC4 key (hex)":     hex.EncodeToString(testKey()),
			} {
				if got := fieldOf(c, k); got != want {
					t.Errorf("field %q = %q, want %q", k, got, want)
				}
			}
			if c.Source != "SETTINGS resource of the PE file" {
				t.Errorf("Source = %q", c.Source)
			}
		})
	}
}

// A walk that takes the first resource, or the first RCDATA, reads a decoy.
func TestSettingsResourceIsFoundAmongDecoyResources(t *testing.T) {
	pe := remcosPE(false, testBlob(t)) // decoys: an icon, RCDATA before and after, a manifest
	if got := remcosExtract(pe.File, false); len(got) != 1 || len(got[0].C2) != 2 {
		t.Fatalf("got %+v", got)
	}
}

// A key length read as a signed byte, or capped at 127, loses every
// configuration built with a long key (Fortinet's figure shows 0xB1 = 177).
func TestKeyLengthByteIsUnsigned(t *testing.T) {
	for _, n := range []int{1, 76, 127, 128, 177, 255} {
		key := keyOf(n)
		cfg, ok := decodeSettings(settingsBlob(t, key, remcosPlain(testDelim, testConfig())))
		if !ok {
			t.Errorf("%d-byte key: no configuration", n)
			continue
		}
		if !reflect.DeepEqual(cfg.C2, wantC2) {
			t.Errorf("%d-byte key: C2 = %+v", n, cfg.C2)
		}
		if got := fieldOf(cfg, "RC4 key (hex)"); got != hex.EncodeToString(key) {
			t.Errorf("%d-byte key: key field = %q", n, got)
		}
	}
}

// Elastic and shadowshell.io print the delimiter's inner bytes in different
// orders; a build with either must decode.
func TestAcceptsBothPublishedDelimiterSpellings(t *testing.T) {
	for name, d := range map[string][]byte{"shadowshell": testDelim, "elastic": elasticDel} {
		cfg, ok := decodeSettings(settingsBlob(t, testKey(), remcosPlain(d, testConfig())))
		if !ok || !reflect.DeepEqual(cfg.C2, wantC2) {
			t.Errorf("%s delimiter: ok=%v C2=%+v", name, ok, cfg.C2)
		}
	}
}

// The delimiter is the only proof that a key was right: without that gate a
// SETTINGS resource that is not Remcos', or a damaged one, becomes a card of
// noise.
func TestWrongKeyIsNotMistakenForAConfig(t *testing.T) {
	blob := testBlob(t)
	blob[1+10] ^= 0xff // a byte of the key
	if cfg, ok := decodeSettings(blob); ok {
		t.Fatalf("decoded a configuration from a corrupted key: %+v", cfg)
	}
}

func TestShortOrEmptyBlobsAreNotConfigurations(t *testing.T) {
	for name, blob := range map[string][]byte{
		"empty":               nil,
		"only a length":       {5},
		"key length 0":        {0, 1, 2, 3, 4},
		"key fills the blob":  append([]byte{4}, 1, 2, 3, 4),
		"key longer than it":  append([]byte{200}, make([]byte, 50)...),
		"key and one byte":    append([]byte{4}, 1, 2, 3, 4, 5),
		"plausible but noise": append([]byte{3, 1, 2, 3}, []byte(strings.Repeat("noise", 400))...),
	} {
		if cfg, ok := decodeSettings(blob); ok {
			t.Errorf("%s: decoded %+v", name, cfg)
		}
	}
}

// FindResource compares names without case; the walk must match the whole
// name, not a prefix of it, and only under RT_RCDATA.
func TestResourceNameMustMatchWholeNameIgnoringCase(t *testing.T) {
	blob := testBlob(t)
	for _, tc := range []struct {
		name string
		res  testRes
		want bool
	}{
		{"exact", testRes{typ: 10, name: "SETTINGS", data: blob}, true},
		{"lower case", testRes{typ: 10, name: "settings", data: blob}, true},
		{"prefix of the name", testRes{typ: 10, name: "SETTING", data: blob}, false},
		{"name is a prefix", testRes{typ: 10, name: "SETTINGSX", data: blob}, false},
		{"another name", testRes{typ: 10, name: "CONFIG", data: blob}, false},
		{"not RCDATA", testRes{typ: 6, name: "SETTINGS", data: blob}, false},
		{"numbered, not named", testRes{typ: 10, id: 1, data: blob}, false},
	} {
		got := remcosExtract(peWith(false, []testRes{tc.res}).File, false)
		if (len(got) == 1) != tc.want {
			t.Errorf("%s: found = %v, want %v", tc.name, len(got) == 1, tc.want)
		}
	}
}

func TestC2EntryForms(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []Endpoint
	}{
		{"h.example.net:2404:1\x1e", []Endpoint{{"h.example.net", 2404, boolp(true), "h.example.net:2404:1"}}},
		{"h.example.net:2404:0", []Endpoint{{"h.example.net", 2404, boolp(false), "h.example.net:2404:0"}}},
		// Older builds (Fortinet's 2.5.0 example) have no third part.
		{"h.example.net:10005", []Endpoint{{"h.example.net", 10005, nil, "h.example.net:10005"}}},
		// Uptycs calls the third part "password": anything but 0/1 says nothing about TLS.
		{"h.example.net:2404:hunter2", []Endpoint{{"h.example.net", 2404, nil, "h.example.net:2404:hunter2"}}},
		{"a.example.net:1:1\x1eb.example.net:65535:0\x1e", []Endpoint{
			{"a.example.net", 1, boolp(true), "a.example.net:1:1"},
			{"b.example.net", 65535, boolp(false), "b.example.net:65535:0"}}},
		{"\x1e\x1e", nil},
		{"", nil},
	} {
		if got := parseC2([]byte(tc.in)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("parseC2(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
}

// An entry that does not parse as host:port stays visible in Raw but has no
// Host: that field is what turns into an indicator in the exports.
func TestC2EntryThatIsNotAHostAndPortHasNoHost(t *testing.T) {
	for _, in := range []string{
		"h.example.net:0:1", "h.example.net:65536:1", "h.example.net:x:1", "h.example.net",
		"bad host!:80:1", "has/slash.example.net:80", ":80:1", "a:b:c:d", "[::1]:80:1",
		"\x01\x02.example.net:80",
		// Not printable, so shown as "hex:0001": that text must not be read
		// as the host "hex" and the port 1.
		"\x00\x01",
	} {
		got := parseC2([]byte(in))
		if len(got) != 1 || got[0].Host != "" || got[0].Port != 0 || got[0].Raw == "" {
			t.Errorf("parseC2(%q) = %+v, want one entry with no Host", in, got)
		}
	}
}

func TestC2ListIsCapped(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 5*maxC2; i++ {
		b.WriteString("h.example.net:2404:1\x1e")
	}
	if got := parseC2([]byte(b.String())); len(got) != maxC2 {
		t.Fatalf("entries = %d, want %d", len(got), maxC2)
	}
}

// Text the sample chose goes into a card, an event and the exports; control
// characters (escape sequences, newlines) and bidi overrides must never get
// there raw.
func TestHostileTextNeverReachesTheConfigRaw(t *testing.T) {
	set := testConfig()
	set[fMutex] = []byte("evil\u202eexe.txt") // U+202E: right-to-left override, written as an escape so the source shows it
	set[fBotnet] = []byte("a\x1b[2Jb")
	set[fLicense] = []byte("line1\nline2")
	set[fInstallSub] = []byte("\xff\xfe\xfd")
	set[fC2] = []byte("x\x1b.example.net:80:1\x1e203.0.113.7:2404:1")
	cfg, ok := decodeSettings(settingsBlob(t, testKey(), remcosPlain(testDelim, set)))
	if !ok {
		t.Fatal("no configuration")
	}
	check := func(what, s string) {
		for _, r := range s {
			if !unicode.IsGraphic(r) {
				t.Errorf("%s holds U+%04X: %q", what, r, s)
			}
		}
	}
	for _, f := range cfg.Fields {
		check("field "+f.Key, f.Value)
	}
	for _, e := range cfg.C2 {
		check("C2 entry", e.Raw)
		check("C2 host", e.Host)
	}
	if got := fieldOf(cfg, "Mutex"); !strings.HasPrefix(got, "hex:") {
		t.Errorf("Mutex = %q, want the hex form", got)
	}
	if len(cfg.C2) != 2 || cfg.C2[0].Host != "" || cfg.C2[1].Host != "203.0.113.7" {
		t.Errorf("C2 = %+v", cfg.C2)
	}
}

func TestLongTextIsTruncated(t *testing.T) {
	set := testConfig()
	set[fMutex] = []byte(strings.Repeat("m", 10*maxText))
	cfg, _ := decodeSettings(settingsBlob(t, testKey(), remcosPlain(testDelim, set)))
	if got := fieldOf(cfg, "Mutex"); len(got) != maxText {
		t.Fatalf("mutex length = %d, want %d", len(got), maxText)
	}
}

func TestInstallPath(t *testing.T) {
	for _, tc := range []struct {
		folder, dir, file []byte
		want              string
	}{
		{[]byte("8"), wide("Remcos"), wide("remcos.exe"), `%ProgramData%\Remcos\remcos.exe`},
		{[]byte{8}, wide("Remcos"), wide("remcos.exe"), `%ProgramData%\Remcos\remcos.exe`}, // a raw byte, as the 4.2.0 dump has for one folder
		{[]byte("0"), nil, []byte("a.exe"), `%Temp%\a.exe`},
		{[]byte("1"), []byte("d"), []byte("a.exe"), `the sample's own folder\d\a.exe`},
		{[]byte("4"), nil, []byte("a.exe"), `%WinDir%\System32 (or SysWOW64)\a.exe`}, // the two sources differ on 4
		{[]byte("99"), nil, []byte("a.exe"), `folder #99\a.exe`},
		{nil, nil, nil, ""},
	} {
		if got := installPath(tc.folder, tc.dir, tc.file); got != tc.want {
			t.Errorf("installPath(%q,%q,%q) = %q, want %q", tc.folder, tc.dir, tc.file, got, tc.want)
		}
	}
}

// The 4.2.0 dump holds flags as the bytes 00/01, Fortinet's 2.5.0 example as
// the text "0"/"1": a reader of only one loses every flag of the other.
func TestFlagIsReadAsARawByteOrAsText(t *testing.T) {
	for _, tc := range []struct {
		in       []byte
		on, isOK bool
	}{
		{[]byte{0}, false, true}, {[]byte{1}, true, true},
		{[]byte("0"), false, true}, {[]byte("1"), true, true},
		{[]byte{2}, false, false}, {[]byte("2"), false, false}, {[]byte("01"), false, false}, {nil, false, false},
	} {
		if on, ok := flag(tc.in); on != tc.on || ok != tc.isOK {
			t.Errorf("flag(%q) = %v, %v; want %v, %v", tc.in, on, ok, tc.on, tc.isOK)
		}
	}
}

// The field numbers are the published tables' (remcos.go point 4: Elastic part
// 3, and shadowshell.io where it agrees), written out here as literals and not
// through the fXxx constants the reader uses, so renumbering a constant
// changes the answer. Neighbouring fields differ on purpose: a field read one
// index off shows.
func TestFieldsAreReadFromTheIndicesThePublishedTablesGive(t *testing.T) {
	on, off := []byte{1}, []byte{0}
	set := map[int][]byte{
		0x0: []byte("h.example.net:1:1"),
		0x1: []byte("BOT"), // botnet name
		0x2: []byte("9"),   // connect interval
		0x3: on,            // install
		0x4: off,           // HKCU Run
		0x5: on,            // HKLM Run
		0x6: off, 0x7: off, // not read
		0x8: on,                            // HKLM Policies\Explorer\Run
		0x9: []byte("6"),                   // install parent folder: %AppData%
		0xa: wide("f.exe"),                 // install file name
		0xb: []byte("x"), 0xc: []byte("y"), // not read
		0xd:  on,            // process injection
		0xe:  []byte("MTX"), // mutex
		0xf:  []byte("1"),   // keylogger: all windows
		0x10: []byte("z"),   // not read
		0x11: wide("k.log"), // keylogger file name
		0x14: on,            // screenshots
		0x23: on,            // audio recording
		0x27: on,            // disable UAC
		0x30: wide("Dir"),   // install directory name
		0x34: []byte("LIC"), // license
	}
	cfg, ok := decodeSettings(settingsBlob(t, keyOf(8), remcosPlain(testDelim, set)))
	if !ok {
		t.Fatal("no configuration")
	}
	for k, want := range map[string]string{
		"Botnet name": "BOT", "Mutex": "MTX", "License": "LIC", "Connect interval": "9 s",
		"Install": `yes, as %AppData%\Dir\f.exe`, "Persistence": `HKLM Run, HKLM Policies\Explorer\Run`,
		"Process injection": "yes", "Keylogger": "all windows, log file k.log", "Screenshots": "yes",
		"Audio recording": "yes", "Disables UAC": "yes",
	} {
		if got := fieldOf(cfg, k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func TestPersistenceNamesWhatIsSetAndNoneWhenAllOff(t *testing.T) {
	set := map[int][]byte{fC2: []byte("h.example.net:1:1"), fRunHKCU: {0}, fRunHKLM: []byte("0"), fPolicies: {0}}
	cfg, _ := decodeSettings(settingsBlob(t, keyOf(8), remcosPlain(testDelim, set)))
	if got := fieldOf(cfg, "Persistence"); got != "none" {
		t.Errorf("all off: Persistence = %q", got)
	}
	// An index the build does not set tells nothing: no field, not "none".
	cfg, _ = decodeSettings(settingsBlob(t, keyOf(8), remcosPlain(testDelim, map[int][]byte{fC2: []byte("h.example.net:1:1")})))
	if got := fieldOf(cfg, "Persistence"); got != "" {
		t.Errorf("unset: Persistence = %q", got)
	}
}

// The one real configuration: see published_test.go for what it does and
// does not prove.
func TestPublishedRemcos420ConfigDecodes(t *testing.T) {
	key, err := hex.DecodeString(publishedRemcosKeyHex)
	if err != nil || len(key) != 118 {
		t.Fatalf("key: %v, %d bytes", err, len(key))
	}
	plain, err := hex.DecodeString(publishedRemcosPlainHex)
	if err != nil {
		t.Fatal(err)
	}
	cfg, ok := decodeSettings(settingsBlob(t, key, plain))
	if !ok {
		t.Fatal("no configuration")
	}
	want := []Endpoint{{"gdyhjjdhbvxgsfe.gotdns.ch", 2718, boolp(true), "gdyhjjdhbvxgsfe.gotdns.ch:2718:1"}}
	if !reflect.DeepEqual(cfg.C2, want) {
		t.Errorf("C2 = %+v, want %+v", cfg.C2, want)
	}
	wantFields := []Field{
		{"Botnet name", "RemoteHost"},
		{"Mutex", "Rmc-JQX1JF"},
		{"License", "D75EA3DE2AD117E4485816EF2A4A46F1"},
		{"Connect interval", "1 s"},
		{"Install", "no"}, // the sample really has 0x3 = 00 with both Run keys set
		{"Persistence", "HKCU Run, HKLM Run"},
		{"Process injection", "no"},
		{"Keylogger", "all windows, log file logs.dat"},
		{"Screenshots", "no"},
		{"Audio recording", "no"},
		{"Disables UAC", "no"},
		{"RC4 key (hex)", publishedRemcosKeyHex},
	}
	if !reflect.DeepEqual(cfg.Fields, wantFields) {
		t.Errorf("fields:\n got %+v\nwant %+v", cfg.Fields, wantFields)
	}
	// The same plaintext in a PE of ours must be found by the walk too.
	if got := remcosExtract(remcosPE(true, settingsBlob(t, key, plain)).File, false); len(got) != 1 {
		t.Errorf("walk found %d configurations", len(got))
	}
}
