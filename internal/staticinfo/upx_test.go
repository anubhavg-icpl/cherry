package staticinfo

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"slices"
	"strings"
	"testing"
)

// fixture reads testdata/<name>: real UPX 5.3.1 output, and the plain program
// one of them was made from. testdata/README.md says how they were built; the
// tests below pin the layout facts observed in them.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const upxMagicHint = `"UPX!" header magic`

// renameSections overwrites the names of a PE's first sections (what malware
// does to UPX's UPX0/UPX1/UPX2), through the section table.
func renameSections(t *testing.T, b []byte, names ...string) {
	t.Helper()
	lfanew := int(binary.LittleEndian.Uint32(b[0x3c:]))
	count := int(binary.LittleEndian.Uint16(b[lfanew+6:]))
	table := lfanew + 24 + int(binary.LittleEndian.Uint16(b[lfanew+20:]))
	if len(names) > count {
		t.Fatalf("PE has %d sections, cannot rename %d", count, len(names))
	}
	for i, n := range names {
		clear(b[table+40*i : table+40*i+8])
		copy(b[table+40*i:], n)
	}
}

// firstRawOffset is where the first section with raw data starts in the file.
func firstRawOffset(t *testing.T, b []byte) int {
	t.Helper()
	f, err := pe.NewFile(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	first := len(b)
	for _, s := range f.Sections {
		if s.Size > 0 {
			first = min(first, int(s.Offset))
		}
	}
	return first
}

// UPX copies the packed file's COFF header as it was, so a PE that had a
// symbol table (any unstripped gcc/mingw build, every Go PE) is left with a
// PointerToSymbolTable past the end of the much smaller packed file. debug/pe
// refused such a file, Analyze returned nil and the analyst got no Static
// card at all, for exactly the files whose packer hints matter. Overlay and
// imphash are what pefile (commit f99b40be) reports for the same files.
func TestRealUPXPackedPEsWithADanglingSymbolTableAreStillAnalysed(t *testing.T) {
	for _, tc := range []struct {
		file, format, machine string
		overlay               int64
	}{
		{"tiny-pe64.upx.bin", "PE32+", "x86-64", 3145},
		{"tiny-pe32.upx.bin", "PE32", "i386", 3205},
	} {
		b := fixture(t, tc.file)
		at, ok := coffSymbolOffset(b)
		if !ok {
			t.Fatalf("%s: no COFF header", tc.file)
		}
		// PointerToSymbolTable, then NumberOfSymbols; the string table follows
		// the symbols and starts with a 4-byte length.
		ptr, n := binary.LittleEndian.Uint32(b[at:]), binary.LittleEndian.Uint32(b[at+4:])
		if ptr == 0 || uint64(ptr)+18*uint64(n)+4 <= uint64(len(b)) {
			t.Fatalf("%s: its symbol table pointer is no longer outside the file, so it cannot show the bug", tc.file)
		}
		info := Analyze(b)
		if info == nil || info.PE == nil {
			t.Fatalf("%s: a real UPX-packed PE was not analysed", tc.file)
		}
		var sections []string
		for _, s := range info.Sections {
			sections = append(sections, s.Name)
		}
		want := []string{"UPX0", "UPX1", "UPX2"}
		if info.Format != tc.format || info.PE.Machine != tc.machine || !slices.Equal(sections, want) || info.PE.EntrySection != "UPX1" {
			t.Errorf("%s: %s %s, sections %v, entry in %q", tc.file, info.Format, info.PE.Machine, sections, info.PE.EntrySection)
		}
		for _, name := range want {
			if h := `section "` + name + `" (UPX)`; !slices.Contains(info.Packer, h) {
				t.Errorf("%s: no packer hint %s in %q", tc.file, h, info.Packer)
			}
		}
		if info.PE.Overlay != tc.overlay {
			t.Errorf("%s: overlay %d, pefile says %d", tc.file, info.PE.Overlay, tc.overlay)
		}
		if got, want := info.PE.Imphash, "6ed4f5f04d62b18d96b26d6db7c18840"; got != want {
			t.Errorf("%s: imphash %q (%s), pefile says %q", tc.file, got, info.PE.ImphashNote, want)
		}
	}
}

// In UPX's PE output the 5-byte version string and then "UPX!" start at the
// end of the section table. With UPX's three sections that is 0x1f0 for PE32,
// so "UPX!" (0x1f5) sits in the header padding, but 0x200 for PE32+, exactly
// SizeOfHeaders: the magic (0x205) is the start of UPX1's raw data. The
// search used to stop at SizeOfHeaders and so found 32-bit magics only. The
// sections are renamed (malware does, to hide UPX0/UPX1) so that the magic is
// the only evidence left; the symbol table pointer is zeroed to keep this
// test about the window alone.
func TestUPXMagicIsFoundInBothPELayoutsEvenWhenSectionsAreRenamed(t *testing.T) {
	for _, file := range []string{"tiny-pe64.upx.bin", "tiny-pe32.upx.bin"} {
		b := slices.Clone(fixture(t, file))
		at, ok := coffSymbolOffset(b)
		if !ok {
			t.Fatalf("%s: no COFF header", file)
		}
		clear(b[at : at+8])
		renameSections(t, b, ".text", ".data", ".rsrc")
		info := Analyze(b)
		if info == nil || !slices.Equal(info.Packer, []string{upxMagicHint}) {
			t.Errorf("%s: %+v, want the magic as the only packer hint", file, info)
		}
	}
}

// A PE that merely contains "UPX!" must not look packed, which is why the
// search has a window. The same program unpacked is the control; the string is
// written into zero padding, once inside the window UPX's own unpacker reads
// (from 64 bytes before the first raw data, 1 KiB) and once past it.
func TestPEThatMerelyMentionsUPXPastTheHeaderWindowIsNotFlagged(t *testing.T) {
	plain := fixture(t, "tiny-pe64.bin")
	if info := Analyze(plain); info == nil || len(info.Packer) != 0 {
		t.Fatalf("the unpacked control already has packer hints: %+v", info)
	}
	first := firstRawOffset(t, plain)
	for _, tc := range []struct {
		where   string
		at      int
		flagged bool
	}{
		{"256 bytes into the first section", first + 0x100, true},
		{"1280 bytes into it", first + 0x500, false},
	} {
		b := slices.Clone(plain)
		if !slices.Equal(b[tc.at:tc.at+4], make([]byte, 4)) {
			t.Fatalf("%s: offset %#x is not zero padding in the control", tc.where, tc.at)
		}
		copy(b[tc.at:], "UPX!")
		info := Analyze(b)
		if info == nil {
			t.Fatalf("%s: not analysed", tc.where)
		}
		if got := slices.Contains(info.Packer, upxMagicHint); got != tc.flagged {
			t.Errorf("%s: magic hint %v, want %v (%q)", tc.where, got, tc.flagged, info.Packer)
		}
	}
}

// The first "UPX!" of a packed ELF is l_info.l_magic, right after the program
// headers: file offset 0x1b4 here (0x124-0x21c across the other real files
// seen, see upx.go). UPX writes no section headers, so the PT_LOAD segments
// stand in for sections. The entropy hint fires on this file as well; the
// test asks for the magic hint itself.
func TestRealUPXPackedELFIsFlaggedByTheMagicInItsFirstBytes(t *testing.T) {
	info := Analyze(fixture(t, "tiny-elf64.upx.bin"))
	if info == nil || info.ELF == nil {
		t.Fatal("a real UPX-packed ELF was not analysed")
	}
	if info.Format != "ELF64" || info.SectionCount != 2 || !strings.HasPrefix(info.Sections[0].Name, "segment ") {
		t.Errorf("%s, %d sections %+v", info.Format, info.SectionCount, info.Sections)
	}
	if !slices.Contains(info.Packer, upxMagicHint) {
		t.Errorf("no %s among %q", upxMagicHint, info.Packer)
	}
}
