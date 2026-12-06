package staticinfo

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"math/rand"
	"os"
	"slices"
	"strings"
	"testing"
)

// imp is one DLL of a hand-built import table: funcs are names (string)
// or ordinals (uint16).
type imp struct {
	dll   string
	funcs []any
}

// minimalPE builds the smallest PE32+ debug/pe and pefile both accept: one
// ".idata" section (RVA 0x1000, file 0x200) holding the import table. Hand
// built so the imphash below does not move with the Go toolchain's imports.
func minimalPE(imps []imp) []byte {
	b := make([]byte, 0x400)
	le16 := func(off int, v uint16) { binary.LittleEndian.PutUint16(b[off:], v) }
	le32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
	le64 := func(off int, v uint64) { binary.LittleEndian.PutUint64(b[off:], v) }
	copy(b, "MZ")
	le32(0x3c, 0x40)
	copy(b[0x40:], "PE\x00\x00")
	le16(0x44, 0x8664)    // Machine
	le16(0x46, 1)         // NumberOfSections
	le16(0x54, 240)       // SizeOfOptionalHeader
	le16(0x56, 0x22)      // executable, large-address aware
	const oh = 0x58       // optional header
	le16(oh, 0x20b)       // PE32+
	le32(oh+16, 0x1000)   // AddressOfEntryPoint
	le64(oh+24, 0x400000) // ImageBase
	le32(oh+32, 0x1000)   // SectionAlignment
	le32(oh+36, 0x200)    // FileAlignment
	le32(oh+56, 0x2000)   // SizeOfImage
	le32(oh+60, 0x200)    // SizeOfHeaders
	le16(oh+68, 3)        // console
	le32(oh+108, 16)      // NumberOfRvaAndSizes
	le32(oh+112+8, 0x1000)
	le32(oh+112+12, 0x200) // import directory
	const sh = oh + 240
	copy(b[sh:], ".idata")
	le32(sh+8, 0x200)       // VirtualSize
	le32(sh+12, 0x1000)     // VirtualAddress
	le32(sh+16, 0x200)      // SizeOfRawData
	le32(sh+20, 0x200)      // PointerToRawData
	le32(sh+36, 0xc0000040) // initialized data, read, write
	off := func(rva int) int { return rva - 0x1000 + 0x200 }
	// descriptors at 0x1000, thunk arrays right after, names from 0x1100
	thunks, names := 0x1000+20*(len(imps)+1), 0x1100
	name := func(s string, hint bool) int {
		rva := names
		if hint {
			names += 2
		}
		copy(b[off(names):], s)
		names += len(s) + 1
		return rva
	}
	for i, im := range imps {
		d := off(0x1000 + 20*i)
		le32(d, uint32(thunks)) // OriginalFirstThunk
		le32(d+12, uint32(name(im.dll, false)))
		le32(d+16, uint32(thunks)) // FirstThunk: same array, unbound
		for _, f := range im.funcs {
			switch f := f.(type) {
			case string:
				le64(off(thunks), uint64(name(f, true)))
			case uint16:
				le64(off(thunks), 1<<63|uint64(f))
			}
			thunks += 8
		}
		thunks += 8
	}
	return b
}

// pefile's imphash: Cherry's must be the same number, or a pivot from
// VirusTotal, YARA's pe.imphash() or a CAPE report finds nothing. The
// expected value is what pefile (commit f99b40be) get_imphash() returns for
// this exact file: ".dll" dropped and lower-cased, Winsock ordinal 23 named
// "socket" from the frozen table, an unknown ordinal "ord9999".
func TestImphashMatchesPefileIncludingWinsockOrdinals(t *testing.T) {
	b := minimalPE([]imp{
		{"KERNEL32.dll", []any{"ExitProcess", "GetProcAddress"}},
		{"WS2_32.dll", []any{uint16(23), uint16(9999)}},
		{"wsock32.dll", []any{uint16(3)}},
		{"evil.exe", []any{"Run"}},
	})
	info := Analyze(b)
	if info == nil || info.PE == nil {
		t.Fatal("minimal PE not parsed")
	}
	if got, want := info.PE.Imphash, "5ad711be3f76395f5310bdf7e6463a94"; got != want {
		t.Fatalf("imphash %q (%s), want pefile's %q", got, info.PE.ImphashNote, want)
	}
	if f := info.PE.Imports[1].Funcs; strings.Join(f, ",") != "socket,ord9999" {
		t.Fatalf("Winsock imports shown as %v", f)
	}
}

// oleaut32 ordinals are named from pefile's frozen imphash table, not from
// the larger table pefile shows names from: 144 is "DllCanUnloadNow" in the
// first and "BSTR_UserFree64" in the second, and 302 is only in the second,
// so here it stays "ord302". The expected value is what pefile (commits
// a8561136, 4b55a8b5 and f99b40be) and YARA-X 1.25's pe.imphash() return for
// a PE built by minimalPE with exactly these imports; pefile 2024.8.26, which
// still hashed with the other table, returns fff6e6ca7dbf4cfad846057baacad26c.
// "oleaut32" without ".dll" is not in pefile's table either, so its ordinal 2
// stays "ord2".
func TestImphashMatchesPefileForOleaut32OrdinalImports(t *testing.T) {
	b := minimalPE([]imp{
		{"KERNEL32.dll", []any{"ExitProcess"}},
		{"OLEAUT32.dll", []any{uint16(2), uint16(6), uint16(9), uint16(144), uint16(302), uint16(443), uint16(9999)}},
		{"oleaut32", []any{uint16(2)}},
	})
	info := Analyze(b)
	if info == nil || info.PE == nil {
		t.Fatal("minimal PE not parsed")
	}
	if got, want := info.PE.Imphash, "dbd240447a1ed1b84b1ac95e81ab098e"; got != want {
		t.Fatalf("imphash %q (%s), want pefile's %q", got, info.PE.ImphashNote, want)
	}
	want := "SysAllocString,SysFreeString,VariantClear,DllCanUnloadNow,ord302,UnRegisterTypeLibForUser,ord9999"
	if got := strings.Join(info.PE.Imports[1].Funcs, ","); got != want {
		t.Fatalf("oleaut32 imports shown as %s, want %s", got, want)
	}
}

// The imphash ordinal tables are copied data that must not drift. Each
// digest is the sha256 of "<ordinal>=<name>\n" lines in ascending ordinal
// order, computed from the ord_names dict of pefile's ordlookup/imphash_<dll>.py
// (commit a8561136, unchanged at f99b40be) with Python's ast.literal_eval. One
// changed, dropped or added entry fails it, including entries no imphash test
// uses.
func TestImphashOrdinalTablesAreTheFrozenPefileTables(t *testing.T) {
	for _, tc := range []struct {
		file    string
		table   map[uint16]string
		entries int
		sha256  string
	}{
		{"imphash_ws2_32.py", ws2_32Ordinals, 117, "a71736c0f82c621074bbeb28c567a980ca435624f5ca736264106581e8eef50f"},
		{"imphash_oleaut32.py", oleaut32Ordinals, 398, "dab218866ee4964a0f3d14455c931860f16511a484a1a2d9c3916da54c636a14"},
	} {
		h := sha256.New()
		for _, ord := range slices.Sorted(maps.Keys(tc.table)) {
			fmt.Fprintf(h, "%d=%s\n", ord, tc.table[ord])
		}
		if got := hex.EncodeToString(h.Sum(nil)); len(tc.table) != tc.entries || got != tc.sha256 {
			t.Errorf("%s: %d entries, sha256 %s; pefile's has %d, %s", tc.file, len(tc.table), got, tc.entries, tc.sha256)
		}
	}
}

// The ELF fixture is this test binary: Go, unpacked. It also contains the
// string "UPX!" (in this very file), which must not read as UPX's header.
func TestThisTestBinaryIsAnUnpackedELF(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b, []byte("\x7fELF")) {
		t.Skip("not an ELF platform")
	}
	info := Analyze(b)
	if info == nil || info.ELF == nil {
		t.Fatal("test binary not parsed")
	}
	e := info.ELF
	if len(info.Packer) != 0 {
		t.Fatalf("packer hints on a plain Go binary: %v", info.Packer)
	}
	if info.Format != "ELF64" || e.Machine == "" || e.Static != (e.Interpreter == "") {
		t.Fatalf("ELF: %s %+v", info.Format, e)
	}
	text := false
	for _, s := range info.Sections {
		text = text || s.Name == ".text" && s.Exec && !s.Write && s.Entropy > 4 && s.Entropy < highEntropy
	}
	if !text || info.SectionCount < len(info.Sections) || info.Entropy <= 0 || info.Entropy > 8 {
		t.Fatalf("sections %d/%d, entropy %v: %+v", len(info.Sections), info.SectionCount, info.Entropy, info.Sections)
	}
}

// Hostile input: a file cut inside its headers, random bytes behind a
// valid magic, and random damage to real headers must give nil or an
// Info, never a panic or a hang.
func TestTruncatedOrGarbageFilesGiveNothingAndNeverPanic(t *testing.T) {
	pe := minimalPE([]imp{{"kernel32.dll", []any{"ExitProcess"}}})
	exe, _ := os.Executable()
	elfBytes, _ := os.ReadFile(exe)
	rng := rand.New(rand.NewSource(1))
	junk := make([]byte, 4096)
	rng.Read(junk)
	for name, b := range map[string][]byte{
		"PE cut in its headers": pe[:0x100],
		"MZ then junk":          append([]byte("MZ"), junk...),
		"ELF magic then junk":   append([]byte("\x7fELF"), junk...),
		"empty":                 nil,
		"text":                  []byte("MZ...AsyncRAT..."),
	} {
		if info := Analyze(b); info != nil {
			t.Errorf("%s: got %+v, want nothing", name, info)
		}
	}
	for _, base := range [][]byte{pe, elfBytes[:min(len(elfBytes), 1<<16)]} {
		for range 3000 {
			b := append([]byte(nil), base...)
			for range 1 + rng.Intn(8) {
				b[rng.Intn(min(len(b), 0x400))] = byte(rng.Intn(256))
			}
			Analyze(b[:rng.Intn(len(b)+1)])
		}
	}
}
