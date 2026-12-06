package malcfg

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// === dumps ===
//
// internal/agent/memdump.go writes the regions it picked back to back, no
// header, code regions first, then private writable ones, then the rest, each
// by address. These builders make the two shapes a PE takes in that file.

// dumpMapped is an image written whole at one address, as an injector that
// copies headers and sections into one RWX allocation leaves it: the
// headers' page, then every section at its RVA. lead bytes of unrelated
// pages precede it.
func dumpMapped(pe testPE, lead int) []byte {
	return append(bytes.Repeat([]byte{0x90}, lead), pe.Memory...)
}

// dumpReordered is a loader-mapped image after planRegions: other code first,
// a heap, then the image's header page, a data region and the .rsrc region,
// with the image's own .text (an executable region) gone from between them,
// so RVAs are no longer linear from the headers.
func dumpReordered(pe testPE) []byte {
	var d []byte
	d = append(d, bytes.Repeat([]byte{0xcc}, 0x2000)...) // tier 0: executable regions
	d = append(d, make([]byte, 0x3000)...)               // tier 1: a heap
	d = append(d, pe.Memory[:0x1000]...)                 // tier 2: the header page
	d = append(d, bytes.Repeat([]byte{0xab}, 0x2000)...) //         .rdata and .data
	d = append(d, pe.Memory[0x1000:]...)                 //         .rsrc
	return d
}

func TestImageMappedByAnInjectorIsReadInADump(t *testing.T) {
	pe := remcosPE(true, testBlob(t))
	got := remcosExtract(dumpMapped(pe, 0x3000), true)
	if len(got) != 1 || !reflect.DeepEqual(got[0].C2, wantC2) {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(got[0].Source, "0x3000") || !strings.Contains(got[0].Source, howMemory) {
		t.Errorf("Source = %q", got[0].Source)
	}
}

func TestImageWhoseRegionsWereReorderedIsReadInADump(t *testing.T) {
	pe := remcosPE(false, testBlob(t))
	got := remcosExtract(dumpReordered(pe), true)
	if len(got) != 1 || !reflect.DeepEqual(got[0].C2, wantC2) {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(got[0].Source, howSearch) {
		t.Errorf("Source = %q", got[0].Source)
	}
}

// Only a YARA-named family may be searched for in a dump: the deep walk
// reads anywhere in 32 MiB.
func TestDumpIsNotSearchedWithoutDeep(t *testing.T) {
	pe := remcosPE(true, testBlob(t))
	if got := remcosExtract(dumpMapped(pe, 0x1000), false); len(got) != 0 {
		t.Fatalf("a non-PE content was searched: %+v", got)
	}
	// Two shapes the file layout alone can read or not: a whole PE file that
	// starts after other bytes, and a PE whose resource section is not where
	// its headers say. Without deep neither is looked for; with it both are.
	embedded := append(make([]byte, 0x1000), pe.File...)
	moved := append(append([]byte{}, pe.Memory[:0x1000]...), append(make([]byte, 0x2000), pe.Memory[0x1000:]...)...)
	for name, content := range map[string][]byte{"a PE file after other bytes": embedded, "a resource section moved away": moved} {
		if got := remcosExtract(content, false); len(got) != 0 {
			t.Errorf("%s was searched without deep: %+v", name, got)
		}
		if got := remcosExtract(content, true); len(got) != 1 {
			t.Errorf("%s: deep found %d configurations, want 1 (the case would prove nothing)", name, len(got))
		}
	}
}

// A dump whose image headers are gone (wiped by the sample, or not among the
// regions the agent kept) has nothing to anchor the resource section on:
// that is a documented gap, and it must stay an empty result, not a guess.
func TestDumpWithoutPEHeaderYieldsNothing(t *testing.T) {
	pe := remcosPE(true, testBlob(t))
	if got := remcosExtract(pe.Memory[0x1000:], true); len(got) != 0 {
		t.Fatalf("found %+v without a header", got)
	}
}

func TestSeveralImagesInOneDumpAreAllReadAndTheSameImageTwiceIsOne(t *testing.T) {
	other := peWith(true, []testRes{{typ: 10, name: "SETTINGS", data: settingsBlob(t, keyOf(9),
		remcosPlain(testDelim, map[int][]byte{fC2: []byte("other.example.net:1234:1")}))}})
	a, b := remcosPE(true, testBlob(t)), other
	dump := append(append(dumpMapped(a, 0), dumpMapped(b, 0x1000)...), a.Memory...) // a appears twice
	got := remcosExtract(dump, true)
	if len(got) != 2 {
		t.Fatalf("configurations = %d, want 2: %+v", len(got), got)
	}
	if got[0].C2[0].Host != "203.0.113.7" || got[1].C2[0].Host != "other.example.net" {
		t.Errorf("C2 hosts = %q, %q", got[0].C2[0].Host, got[1].C2[0].Host)
	}
}

// "MZ" is two common bytes: a header only counts with PE\0\0 where e_lfanew
// says, and near the start.
func TestStrayMZBytesAreNotImages(t *testing.T) {
	noise := bytes.Repeat([]byte("MZ\x90\x00"), 0x4000)
	if got := imageBases(noise); len(got) != 0 {
		t.Fatalf("images = %v", got)
	}
	at := func(lfanew int) []byte {
		b := make([]byte, 0x2000)
		copy(b, "MZ")
		le.PutUint32(b[0x3c:], uint32(lfanew))
		copy(b[lfanew:], "PE\x00\x00")
		return b
	}
	if !peHeaderAt(at(maxLfanew-0x10), 0) {
		t.Error("a header at the allowed distance was refused")
	}
	if peHeaderAt(at(maxLfanew+0x10), 0) {
		t.Error("a header past the allowed distance was accepted")
	}
	if peHeaderAt(at(0x20), 0) {
		t.Error("an e_lfanew inside the DOS header itself was accepted")
	}
	noSignature := at(0x80)
	copy(noSignature[0x80:], "XX\x00\x00")
	if peHeaderAt(noSignature, 0) {
		t.Error(`an MZ header whose e_lfanew does not point at "PE\0\0" was accepted`)
	}
}

func TestImageCountIsCapped(t *testing.T) {
	pe := remcosPE(false, testBlob(t))
	var dump []byte
	for i := 0; i < 3*maxImages; i++ {
		dump = append(dump, pe.Memory...)
	}
	if got := imageBases(dump); len(got) != maxImages {
		t.Fatalf("images = %d, want %d", len(got), maxImages)
	}
}

// === corrupt input ===

func TestCorruptResourceTreesAreRejectedWithoutPanicking(t *testing.T) {
	const peOff = hdrPE + 4 + 20 // the optional header of a PE32 built by buildPE
	const dirs = 96
	pe := remcosPE(false, testBlob(t))
	lay, rs := pe.Layout, testRawBase
	sec := peOff + 0xe0 // the section table
	for _, tc := range []struct {
		name string
		file []byte
		// found: the configuration may still be read (the corruption is
		// somewhere the walk does not depend on); never asserted true, the
		// point of those rows is not panicking.
		mustNot bool
	}{
		{"type 10 entry points back at the root", patch32(pe.File, rs+lay.TypeEntry[10]+4, 0x80000000), true},
		{"name offset far outside the section", patch32(pe.File, rs+lay.Entry["SETTINGS"], 0x80000000|0x7ffffff0), true},
		{"name length 0xFFFF", append(append([]byte{}, pe.File[:rs+lay.NameStr["SETTINGS"]]...), append([]byte{0xff, 0xff}, pe.File[rs+lay.NameStr["SETTINGS"]+2:]...)...), true},
		{"language directory outside the file", patch32(pe.File, rs+lay.Entry["SETTINGS"]+4, 0x80000000|0x00ffff00), true},
		{"data RVA before the section", patch32(pe.File, rs+lay.DataEntry["SETTINGS"], 0x10), true},
		{"data RVA past the section", patch32(pe.File, rs+lay.DataEntry["SETTINGS"], 0xfffffff0), true},
		{"data size 0xFFFFFFFF", patch32(pe.File, rs+lay.DataEntry["SETTINGS"]+4, 0xffffffff), true},
		{"data size beyond the section", patch32(pe.File, rs+lay.DataEntry["SETTINGS"]+4, 0x10000), true},
		{"data size 0", patch32(pe.File, rs+lay.DataEntry["SETTINGS"]+4, 0), true},
		{"resource directory RVA in no section", patch32(pe.File, peOff+dirs+16, 0x00f00000), true},
		{"resource directory RVA 0", patch32(pe.File, peOff+dirs+16, 0), true},
		{"no data directories", patch32(pe.File, peOff+dirs-4, 0), true},
		{"fewer data directories than the resource one", patch32(pe.File, peOff+dirs-4, 2), true},
		{"section raw pointer past the end", patch32(pe.File, sec+20, 0x00ffff00), true},
		{"section raw size 0", patch32(pe.File, sec+16, 0), true},
		{"root entry counts 0xFFFF", append(append([]byte{}, pe.File[:rs+12]...), append([]byte{0xff, 0xff, 0xff, 0xff}, pe.File[rs+16:]...)...), false},
	} {
		for _, deep := range []bool{false, true} {
			got := remcosExtract(tc.file, deep)
			if tc.mustNot && len(got) != 0 {
				t.Errorf("%s (deep=%v): got %+v", tc.name, deep, got)
			}
		}
	}
}

// The tree has three fixed levels and every directory a bounded number of
// entries, so a directory that lists itself cannot loop; the budget is what
// stops 1024 entries x 1024 entries x 1024 entries of the same directory.
func TestSelfReferencingResourceTreeIsCutOffByTheBudget(t *testing.T) {
	const n = 1024
	data := make([]byte, 16+8*n+2+2*len("SETTINGS"))
	le.PutUint16(data[12:], n/2) // named
	le.PutUint16(data[14:], n/2) // by id
	nameOff := uint32(16 + 8*n)
	le.PutUint16(data[nameOff:], uint16(len("SETTINGS")))
	for i, c := range "SETTINGS" {
		le.PutUint16(data[int(nameOff)+2+2*i:], uint16(c))
	}
	for i := 0; i < n; i++ {
		e := 16 + 8*i
		if i < n/2 {
			le.PutUint32(data[e:], 0x80000000|nameOff)
		} else {
			le.PutUint32(data[e:], rtRCData)
		}
		le.PutUint32(data[e+4:], 0x80000000) // a subdirectory: the root again
	}
	w := &walker{data: data, im: image{secVA: 0x1000, secSpan: 0x1000, dirRVA: 0x1000}, budget: walkBudget}
	if got := w.find("SETTINGS"); got != nil {
		t.Fatalf("found %d bytes in a tree with no data", len(got))
	}
	if w.budget != 0 {
		t.Fatalf("budget left = %d: the walk ended without hitting its bound, so it was not what stopped it", w.budget)
	}
}

// Whatever prefix of a valid PE is all there is, no configuration may come
// out of it that the whole file would not give: RC4 is a stream cipher, so a
// cut blob would decrypt to a prefix of the right text if the length checks
// let it through.
func TestTruncatedFileNeverYieldsAPartialConfig(t *testing.T) {
	pe := remcosPE(true, testBlob(t))
	whole := remcosExtract(pe.File, false)
	if len(whole) != 1 {
		t.Fatalf("the whole file gave %d configurations", len(whole))
	}
	full := 0
	for n := 0; n <= len(pe.File); n++ {
		for _, deep := range []bool{false, true} {
			got := remcosExtract(pe.File[:n], deep)
			if len(got) == 0 {
				continue
			}
			// C2 and Fields both: a cut inside the settings would still give
			// the complete C2 list (it comes first) but fewer fields.
			if len(got) != 1 || !reflect.DeepEqual(got[0].C2, wantC2) || !reflect.DeepEqual(got[0].Fields, whole[0].Fields) {
				t.Fatalf("file cut at %d (deep=%v): %+v", n, deep, got)
			}
			if !deep {
				full++
			}
		}
	}
	if full == 0 {
		t.Fatal("the whole file gave no configuration")
	}
}

// === fuzz ===
//
// The targets call the extractors directly: run's recover would hide the
// very panics they exist to find.

func FuzzRemcosExtract(f *testing.F) {
	pe := remcosPE(true, settingsBlob(f, keyOf(20), remcosPlain(testDelim, testConfig())))
	f.Add(pe.File, false)
	f.Add(pe.Memory, true)
	f.Add(dumpReordered(pe), true)
	f.Add(pe.File[:len(pe.File)/2], true)
	f.Add([]byte("MZ"), true)
	f.Fuzz(func(t *testing.T, data []byte, deep bool) {
		for _, c := range remcosExtract(data, deep) {
			if len(c.C2) > maxC2 || len(c.Fields) > maxFields {
				t.Fatalf("caps exceeded: %d C2, %d fields", len(c.C2), len(c.Fields))
			}
		}
	})
}

func FuzzDecodeSettings(f *testing.F) {
	f.Add(settingsBlob(f, keyOf(20), remcosPlain(testDelim, testConfig())))
	f.Add(settingsBlob(f, keyOf(3), remcosPlain(elasticDel, testConfig())))
	f.Add([]byte{255, 1, 2, 3})
	f.Fuzz(func(t *testing.T, blob []byte) {
		decodeSettings(blob)
	})
}

// FuzzParseRemcos feeds plaintext straight to the field parser, so the fuzzer
// does not have to find a valid RC4 stream first.
func FuzzParseRemcos(f *testing.F) {
	f.Add(remcosPlain(testDelim, testConfig()), keyOf(5))
	f.Add(remcosPlain(elasticDel, testConfig()), keyOf(200))
	f.Fuzz(func(t *testing.T, plain, key []byte) {
		parseRemcos(plain, key)
	})
}
