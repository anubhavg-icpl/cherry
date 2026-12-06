package malcfg

// Fixtures: PE images and Remcos blobs built from the documented formats, so
// the tests need no malware. Nothing here is shared with the code under test:
// the resource tree and the PE headers are written from the PE spec's field
// tables ("PE Format", .rsrc Section), the blob from remcos.go's point 2, the
// plaintext from point 3.

import (
	"bytes"
	"crypto/rc4"
	"encoding/binary"
	"sort"
	"strings"
	"testing"
	"unicode/utf16"
)

var le = binary.LittleEndian

// testRes is one resource of a built tree (language 0x409).
type testRes struct {
	typ  uint16 // type ID: 10 is RCDATA
	name string // "" = an ID resource, numbered id
	id   uint16
	data []byte
}

// treeLayout says where the pieces of a built tree are, as offsets from the
// start of the .rsrc section, so tests can corrupt exactly one of them.
type treeLayout struct {
	TypeEntry map[uint16]int // root directory entry of each type
	TypeDir   map[uint16]int // directory of each type
	Entry     map[string]int // second-level entry of each resource, keyed by resKey
	NameStr   map[string]int // name string of each named resource
	LangDir   map[string]int // language directory
	DataEntry map[string]int // IMAGE_RESOURCE_DATA_ENTRY
	Data      map[string]int // the data itself
}

// resKey identifies a resource of one test tree: its name, or "#<id>".
func resKey(r testRes) string {
	if r.name != "" {
		return r.name
	}
	return "#" + string(rune('0'+r.id%10))
}

// rsrcSection lays out a .rsrc section for resources, the section starting at
// RVA rva: root directory, one directory per type, one language directory
// per resource, the data entries, the name strings, then the data.
func rsrcSection(rva uint32, res []testRes) ([]byte, treeLayout) {
	lay := treeLayout{TypeEntry: map[uint16]int{}, TypeDir: map[uint16]int{}, Entry: map[string]int{},
		NameStr: map[string]int{}, LangDir: map[string]int{}, DataEntry: map[string]int{}, Data: map[string]int{}}
	var typeIDs []uint16
	byType := map[uint16][]testRes{}
	for _, r := range res {
		if _, ok := byType[r.typ]; !ok {
			typeIDs = append(typeIDs, r.typ)
		}
		byType[r.typ] = append(byType[r.typ], r)
	}
	sort.Slice(typeIDs, func(i, j int) bool { return typeIDs[i] < typeIDs[j] })
	var ordered []testRes // named first (by upper-case name), then by id: the order the spec asks for
	typeStart := map[uint16]int{}
	for _, t := range typeIDs {
		rs := byType[t]
		sort.SliceStable(rs, func(i, j int) bool {
			if (rs[i].name != "") != (rs[j].name != "") {
				return rs[i].name != ""
			}
			if rs[i].name != "" {
				return strings.ToUpper(rs[i].name) < strings.ToUpper(rs[j].name)
			}
			return rs[i].id < rs[j].id
		})
		typeStart[t] = len(ordered)
		ordered = append(ordered, rs...)
	}

	off := 16 + 8*len(typeIDs)
	for _, t := range typeIDs {
		lay.TypeDir[t] = off
		off += 16 + 8*len(byType[t])
	}
	langDir := make([]int, len(ordered))
	for i, r := range ordered {
		langDir[i] = off
		lay.LangDir[resKey(r)] = off
		off += 16 + 8
	}
	dataEntry := make([]int, len(ordered))
	for i, r := range ordered {
		dataEntry[i] = off
		lay.DataEntry[resKey(r)] = off
		off += 16
	}
	nameOff := make([]int, len(ordered))
	for i, r := range ordered {
		if r.name != "" {
			nameOff[i] = off
			lay.NameStr[resKey(r)] = off
			off += 2 + 2*len(r.name)
		}
	}
	off = (off + 3) &^ 3
	dataOff := make([]int, len(ordered))
	for i, r := range ordered {
		dataOff[i] = off
		lay.Data[resKey(r)] = off
		off = (off + len(r.data) + 3) &^ 3
	}

	b := make([]byte, off)
	dir := func(at, named, ids int) {
		le.PutUint16(b[at+12:], uint16(named))
		le.PutUint16(b[at+14:], uint16(ids))
	}
	dir(0, 0, len(typeIDs))
	for i, t := range typeIDs {
		lay.TypeEntry[t] = 16 + 8*i
		le.PutUint32(b[16+8*i:], uint32(t))
		le.PutUint32(b[16+8*i+4:], 0x80000000|uint32(lay.TypeDir[t]))
		named := 0
		for _, r := range byType[t] {
			if r.name != "" {
				named++
			}
		}
		dir(lay.TypeDir[t], named, len(byType[t])-named)
		for k, r := range byType[t] {
			e := lay.TypeDir[t] + 16 + 8*k
			j := typeStart[t] + k
			lay.Entry[resKey(r)] = e
			if r.name != "" {
				le.PutUint32(b[e:], 0x80000000|uint32(nameOff[j]))
			} else {
				le.PutUint32(b[e:], uint32(r.id))
			}
			le.PutUint32(b[e+4:], 0x80000000|uint32(langDir[j]))
		}
	}
	for i, r := range ordered {
		dir(langDir[i], 0, 1)
		le.PutUint32(b[langDir[i]+16:], 0x409)
		le.PutUint32(b[langDir[i]+20:], uint32(dataEntry[i]))
		le.PutUint32(b[dataEntry[i]:], rva+uint32(dataOff[i]))
		le.PutUint32(b[dataEntry[i]+4:], uint32(len(r.data)))
		if r.name != "" {
			u := utf16.Encode([]rune(r.name))
			le.PutUint16(b[nameOff[i]:], uint16(len(u)))
			for k, c := range u {
				le.PutUint16(b[nameOff[i]+2+2*k:], c)
			}
		}
		copy(b[dataOff[i]:], r.data)
	}
	return b, lay
}

// testPE is a built image in both layouts: the file as a linker writes it
// and the image as the loader maps it (headers at 0, the section at its RVA).
type testPE struct {
	File, Memory []byte
	Layout       treeLayout
}

const (
	testRVA     = 0x1000 // where the .rsrc section sits in memory
	testRawBase = 0x200  // and in the file
	hdrPE       = 0x80   // e_lfanew
)

// buildPE wraps rsrc (built for RVA testRVA) in a one-section PE32 or PE32+.
func buildPE(is64 bool, rsrc []byte, lay treeLayout) testPE {
	hdr := make([]byte, testRawBase)
	copy(hdr, "MZ")
	le.PutUint32(hdr[0x3c:], hdrPE)
	copy(hdr[hdrPE:], "PE\x00\x00")
	optSize, magic, dirs := 0xe0, uint16(0x10b), 96
	machine := uint16(0x14c)
	if is64 {
		optSize, magic, dirs, machine = 0xf0, 0x20b, 112, 0x8664
	}
	c := hdrPE + 4 // COFF header
	le.PutUint16(hdr[c:], machine)
	le.PutUint16(hdr[c+2:], 1)                // NumberOfSections
	le.PutUint16(hdr[c+16:], uint16(optSize)) // SizeOfOptionalHeader
	le.PutUint16(hdr[c+18:], 0x102)           // executable
	o := c + 20                               // optional header
	le.PutUint16(hdr[o:], magic)
	rawSize := (len(rsrc) + 0x1ff) &^ 0x1ff
	virt := (len(rsrc) + 0xfff) &^ 0xfff
	if is64 {
		le.PutUint64(hdr[o+24:], 0x140000000) // ImageBase
	} else {
		le.PutUint32(hdr[o+28:], 0x400000)
	}
	le.PutUint32(hdr[o+32:], 0x1000)               // SectionAlignment
	le.PutUint32(hdr[o+36:], 0x200)                // FileAlignment
	le.PutUint32(hdr[o+56:], uint32(testRVA+virt)) // SizeOfImage
	le.PutUint32(hdr[o+60:], testRawBase)          // SizeOfHeaders
	le.PutUint16(hdr[o+68:], 2)                    // Subsystem: GUI
	le.PutUint32(hdr[o+dirs-4:], 16)               // NumberOfRvaAndSizes
	le.PutUint32(hdr[o+dirs+8*2:], testRVA)        // IMAGE_DIRECTORY_ENTRY_RESOURCE
	le.PutUint32(hdr[o+dirs+8*2+4:], uint32(len(rsrc)))
	s := o + optSize // section table
	copy(hdr[s:], ".rsrc")
	le.PutUint32(hdr[s+8:], uint32(len(rsrc))) // VirtualSize
	le.PutUint32(hdr[s+12:], testRVA)          // VirtualAddress
	le.PutUint32(hdr[s+16:], uint32(rawSize))  // SizeOfRawData
	le.PutUint32(hdr[s+20:], testRawBase)      // PointerToRawData
	le.PutUint32(hdr[s+36:], 0x40000040)       // initialized data, readable

	file := append(append([]byte{}, hdr...), pad(rsrc, 0x200)...)
	mem := append(pad(hdr, 0x1000), pad(rsrc, 0x1000)...)
	return testPE{File: file, Memory: mem, Layout: lay}
}

// pad extends b with zeros to a multiple of to.
func pad(b []byte, to int) []byte {
	return append(append([]byte{}, b...), make([]byte, (to-len(b)%to)%to)...)
}

// patch32 returns a copy of b with the uint32 at off set to v.
func patch32(b []byte, off int, v uint32) []byte {
	c := append([]byte{}, b...)
	le.PutUint32(c[off:], v)
	return c
}

// === Remcos blobs ===

var (
	testDelim  = []byte{'|', 0x1e, 0x1e, 0x1f, '|'} // remcos.go point 3, shadowshell.io's bytes
	elasticDel = []byte{'|', 0x1f, 0x1e, 0x1e, '|'} // the same point, Elastic's
)

// keyOf is an n-byte key with bytes over 0x7f and a NUL in it: a length read
// as signed, or a key read as text, breaks on it.
func keyOf(n int) []byte {
	k := make([]byte, n)
	for i := range k {
		k[i] = byte(i*37 + 11)
	}
	if n > 3 {
		k[3] = 0
	}
	return k
}

// testKey is 177 bytes: 0xB1, the length Fortinet shows in its figure.
func testKey() []byte { return keyOf(177) }

// wide is s as NUL-terminated UTF-16LE, how Remcos stores some strings.
func wide(s string) []byte {
	var b bytes.Buffer
	for _, c := range utf16.Encode([]rune(s + "\x00")) {
		b.WriteByte(byte(c))
		b.WriteByte(byte(c >> 8))
	}
	return b.Bytes()
}

// remcosPlain joins fields 0..0x38 with delim; unset ones are empty.
func remcosPlain(delim []byte, set map[int][]byte) []byte {
	parts := make([][]byte, 0x39)
	for i := range parts {
		parts[i] = set[i]
	}
	return bytes.Join(parts, delim)
}

// settingsBlob is the SETTINGS resource: key length, key, RC4 ciphertext.
func settingsBlob(t testing.TB, key, plain []byte) []byte {
	t.Helper()
	c, err := rc4.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, len(plain))
	c.XORKeyStream(ct, plain)
	return append(append([]byte{byte(len(key))}, key...), ct...)
}

// testConfig is the synthetic configuration most tests decode: two C2 entries
// (the first in the RFC 5737 documentation range, as the task's example),
// and one of each kind of field.
func testConfig() map[int][]byte {
	return map[int][]byte{
		fC2:          []byte("203.0.113.7:2404:1\x1ec2.example.net:2405:0\x1e"),
		fBotnet:      []byte("TestBotnet"),
		fInterval:    []byte("5"),
		fInstall:     {1},
		fRunHKCU:     {1},
		fRunHKLM:     {0},
		fPolicies:    {1},
		fInstallDir:  []byte("8"),
		fInstallFile: wide("remcos.exe"),
		fInject:      []byte("0"),
		fMutex:       []byte("Rmc-TEST01"),
		fKeylogMode:  []byte("2"),
		fKeylogFile:  wide("logs.dat"),
		fScreenshots: {1},
		fAudio:       {0},
		fDisableUAC:  {1},
		fInstallSub:  wide("Remcos"),
		fLicense:     []byte("0123456789ABCDEF0123456789ABCDEF"),
	}
}

// testBlob is the SETTINGS resource of testConfig under testKey.
func testBlob(t testing.TB) []byte {
	t.Helper()
	return settingsBlob(t, testKey(), remcosPlain(testDelim, testConfig()))
}

// peWith is a PE carrying the resources.
func peWith(is64 bool, res []testRes) testPE {
	b, lay := rsrcSection(testRVA, res)
	return buildPE(is64, b, lay)
}

// remcosPE is a PE carrying blob as RCDATA/SETTINGS among other resources
// (an icon and a manifest around it, other RCDATA resources before and
// after it), so a walk that takes the first resource or the first RCDATA is
// wrong.
func remcosPE(is64 bool, blob []byte) testPE {
	return peWith(is64, []testRes{
		{typ: 3, id: 1, data: []byte("icon bytes")},
		{typ: 10, name: "AAA-FIRST", data: []byte("not the configuration")},
		{typ: 10, name: "SETTINGS", data: blob},
		{typ: 10, name: "ZZZ-LAST", data: []byte("nor this")},
		{typ: 24, id: 1, data: []byte("<manifest/>")},
	})
}

// fieldOf returns the config's field value for key, "" when absent.
func fieldOf(c Config, key string) string {
	for _, f := range c.Fields {
		if f.Key == key {
			return f.Value
		}
	}
	return ""
}
