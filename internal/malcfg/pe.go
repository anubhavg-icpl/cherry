// pe.go: finding a named RCDATA resource in a PE, in a file or in memory.
//
// debug/pe reads the headers and the section table; the resource directory
// has no API there, so the three-level tree (type -> name -> language) is
// walked here, from the layout in Microsoft's "PE Format", ".rsrc Section".
//
// Invariants:
//   - Hostile input. No recursion: the tree has exactly three levels and the
//     walk is three loops, so a directory that points back at itself cannot
//     loop. Every read goes through walker.at, which checks the offset and
//     length against the input in 64-bit arithmetic; entry counts, the total
//     of entries visited, names and the returned blob are capped.
//   - Layout independence: the resource section's bytes are contiguous in
//     the content, whatever the layout, and every offset inside the tree is
//     relative to its directory, and every data RVA is linear with it:
//     blob = dir + (dataRVA - dirRVA). So a candidate position of the
//     directory is all the walk needs; the three ways of finding one (file
//     layout, memory layout, search) differ only there. The search exists
//     because the agent's dump is NOT a memory image: planRegions
//     (internal/agent/memdump.go) concatenates regions executable first, then
//     private writable, then the rest, so a loader-mapped image reaches the
//     dump with its code regions moved away and its RVAs no longer linear
//     from the headers. Its .rsrc region is still whole.
//   - debug/pe has panicked on fuzzed input (staticinfo recovers around it
//     too): parseImage recovers.
package malcfg

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"io"
	"strings"
	"unicode/utf16"
)

const (
	rtRCData       = 10      // RT_RCDATA, a resource type ID
	maxDirEntries  = 1024    // entries read per directory
	walkBudget     = 8192    // entries visited in one walk, over all levels
	maxNameChars   = 64      // longest resource name compared
	maxBlob        = 1 << 20 // largest resource returned; Remcos' is a few KiB
	maxImages      = 64      // PE headers tried in one dump: the sample's own images (planRegions drops system modules)
	searchStride   = 4096    // regions of a dump start on page boundaries
	maxRootEntries = 64      // a root directory with more types than this is not a resource tree
)

// How a resource directory was found, for Config.Source.
const (
	howFile   = "file layout"
	howMemory = "memory layout"
	howSearch = "resource section found by search"
)

// image is what the walk needs of one PE header found in the content.
type image struct {
	base     int    // offset of the MZ header in the content
	dirRVA   uint32 // IMAGE_DIRECTORY_ENTRY_RESOURCE
	secVA    uint32 // the section holding it
	secSpan  uint32 // bytes the section spans, raw or virtual, whichever is more
	rawStart int64  // file offset of the directory, relative to base; -1 when the section has no raw bytes there
}

// parseImage reads the headers of the PE at data[base:]. ok is false for a
// non-PE, a COFF object, or an image without a resource directory.
func parseImage(data []byte, base int) (im image, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	f, err := pe.NewFile(io.NewSectionReader(bytes.NewReader(data), int64(base), int64(len(data)-base)))
	if err != nil {
		return image{}, false
	}
	var dirs []pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		dirs = oh.DataDirectory[:min(int(oh.NumberOfRvaAndSizes), len(oh.DataDirectory))]
	case *pe.OptionalHeader64:
		dirs = oh.DataDirectory[:min(int(oh.NumberOfRvaAndSizes), len(oh.DataDirectory))]
	default:
		return image{}, false
	}
	if len(dirs) <= pe.IMAGE_DIRECTORY_ENTRY_RESOURCE {
		return image{}, false
	}
	d := dirs[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE]
	if d.VirtualAddress == 0 || d.Size < 16 {
		return image{}, false
	}
	for _, s := range f.Sections {
		span := max(s.VirtualSize, s.Size)
		if d.VirtualAddress < s.VirtualAddress || d.VirtualAddress-s.VirtualAddress >= span {
			continue
		}
		im = image{base: base, dirRVA: d.VirtualAddress, secVA: s.VirtualAddress, secSpan: span, rawStart: -1}
		if off := d.VirtualAddress - s.VirtualAddress; off < s.Size && s.Offset != 0 {
			im.rawStart = int64(s.Offset) + int64(off)
		}
		return im, true
	}
	return image{}, false
}

// imageBases returns the offsets of the PE headers in data, at most maxImages.
func imageBases(data []byte) []int {
	var out []int
	for i := 0; len(out) < maxImages && i < len(data); i++ {
		j := bytes.Index(data[i:], []byte("MZ"))
		if j < 0 {
			break
		}
		i += j
		if peHeaderAt(data, i) {
			out = append(out, i)
		}
	}
	return out
}

// blobs passes yield each RCDATA resource called name that one way of
// finding the directory produces, with the name of that way, until yield
// returns true. deep adds the layouts and the search a memory dump needs; a
// file is read in file layout only.
func (im image) blobs(data []byte, name string, deep bool, yield func(blob []byte, how string) bool) {
	try := func(dir int, how string) bool {
		if b := walkSettings(data, dir, im, name); b != nil {
			return yield(b, how)
		}
		return false
	}
	if im.rawStart >= 0 && try(addInt(im.base, im.rawStart), howFile) {
		return
	}
	if !deep {
		return
	}
	if try(addInt(im.base, int64(im.dirRVA)), howMemory) {
		return
	}
	// The search: every page of the content where a resource tree could
	// start, i.e. the page offset the directory has inside its section.
	for p := int(im.dirRVA % searchStride); p+16 <= len(data); p += searchStride {
		if !plausibleRoot(data[p:]) {
			continue
		}
		if try(p, howSearch) {
			return
		}
	}
}

func addInt(a int, b int64) int {
	s := int64(a) + b
	if s < 0 || s > int64(1)<<40 {
		return -1
	}
	return int(s)
}

// plausibleRoot is the cheap pre-filter of the search: a resource root has
// Characteristics 0 and a handful of entries. The walk is the real check.
func plausibleRoot(b []byte) bool {
	if binary.LittleEndian.Uint32(b) != 0 {
		return false
	}
	n := int(binary.LittleEndian.Uint16(b[12:])) + int(binary.LittleEndian.Uint16(b[14:]))
	return n >= 1 && n <= maxRootEntries
}

// walker reads one resource tree. dir is the offset of its root directory
// in data.
type walker struct {
	data   []byte
	dir    int
	im     image
	budget int
}

// walkSettings returns the data of the RCDATA resource called name in the
// tree at data[dir:], or nil.
func walkSettings(data []byte, dir int, im image, name string) []byte {
	if dir < 0 || dir+16 > len(data) {
		return nil
	}
	return (&walker{data: data, dir: dir, im: im, budget: walkBudget}).find(name)
}

// find is the walk: type RCDATA -> a name equal to name -> its data.
func (w *walker) find(name string) []byte {
	for _, t := range w.entries(0) {
		if t.named || t.id != rtRCData || !t.sub {
			continue
		}
		for _, n := range w.entries(t.off) {
			if !n.named || !w.nameIs(n.name, name) {
				continue
			}
			if b := w.leaf(n); b != nil {
				return b
			}
		}
	}
	return nil
}

// entry is one IMAGE_RESOURCE_DIRECTORY_ENTRY.
type entry struct {
	named bool
	id    uint32 // when !named
	name  uint32 // offset of the name string, when named
	sub   bool   // off is a subdirectory, not a data entry
	off   uint32 // relative to the root directory
}

// at returns n bytes at rel from the root directory, or nil.
func (w *walker) at(rel, n uint64) []byte {
	start := uint64(w.dir) + rel
	if rel > uint64(len(w.data)) || start+n > uint64(len(w.data)) {
		return nil
	}
	return w.data[start : start+n]
}

func (w *walker) entries(rel uint32) []entry {
	h := w.at(uint64(rel), 16)
	if h == nil {
		return nil
	}
	named, ids := int(binary.LittleEndian.Uint16(h[12:])), int(binary.LittleEndian.Uint16(h[14:]))
	var out []entry
	for i := 0; i < min(named+ids, maxDirEntries) && w.budget > 0; i++ {
		w.budget--
		b := w.at(uint64(rel)+16+8*uint64(i), 8)
		if b == nil {
			break
		}
		first, second := binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[4:])
		e := entry{sub: second&0x80000000 != 0, off: second & 0x7fffffff}
		if first&0x80000000 != 0 {
			e.named, e.name = true, first&0x7fffffff
		} else {
			e.id = first & 0xffff
		}
		out = append(out, e)
	}
	return out
}

// nameIs compares a resource name (IMAGE_RESOURCE_DIR_STRING_U: a UTF-16
// length, then the characters) with want, ignoring case: FindResource does.
func (w *walker) nameIs(off uint32, want string) bool {
	h := w.at(uint64(off), 2)
	if h == nil {
		return false
	}
	n := int(binary.LittleEndian.Uint16(h))
	if n != len(want) || n > maxNameChars {
		return false
	}
	raw := w.at(uint64(off)+2, 2*uint64(n))
	if raw == nil {
		return false
	}
	u := make([]uint16, n)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	return strings.EqualFold(string(utf16.Decode(u)), want)
}

// leaf follows a named entry to its data: a language directory holding data
// entries (the normal shape), or a data entry directly.
func (w *walker) leaf(e entry) []byte {
	if !e.sub {
		return w.blob(e.off)
	}
	for _, l := range w.entries(e.off) {
		if !l.sub {
			if b := w.blob(l.off); b != nil {
				return b
			}
		}
	}
	return nil
}

// blob reads the IMAGE_RESOURCE_DATA_ENTRY at rel and returns the bytes it
// names, if they lie in the resource's section and in the content.
func (w *walker) blob(rel uint32) []byte {
	h := w.at(uint64(rel), 16)
	if h == nil {
		return nil
	}
	rva, size := uint64(binary.LittleEndian.Uint32(h)), uint64(binary.LittleEndian.Uint32(h[4:]))
	lo, hi := uint64(w.im.secVA), uint64(w.im.secVA)+uint64(w.im.secSpan)
	if size == 0 || size > maxBlob || rva < lo || rva+size > hi {
		return nil
	}
	start := int64(w.dir) + int64(rva) - int64(w.im.dirRVA)
	if start < 0 || uint64(start)+size > uint64(len(w.data)) {
		return nil
	}
	return w.data[start : uint64(start)+size]
}
