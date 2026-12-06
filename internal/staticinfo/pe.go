// pe.go: PE headers via debug/pe; imports, exports and overlay read by hand
// from the data directories, because debug/pe's ImportedSymbols drops
// imports by ordinal (needed for imphash) and has no per-DLL grouping.
//
// Every read goes through peImage.at, which maps an RVA into the file and
// returns nil when any byte of it is outside: a hostile table can point
// anywhere and the walk just stops.
package staticinfo

import (
	"bytes"
	"crypto/md5"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"io"
	"strconv"
	"strings"
)

// packerSections: section names packers and protectors write; lower-cased.
var packerSections = map[string]string{
	"upx0": "UPX", "upx1": "UPX", "upx2": "UPX",
	".aspack": "ASPack", ".adata": "ASPack",
	".mpress1": "MPRESS", ".mpress2": "MPRESS",
	".petite": "Petite", "pec2": "PECompact",
	".nsp0": "NsPack", ".nsp1": "NsPack", ".nsp2": "NsPack",
	".vmp0": "VMProtect", ".vmp1": "VMProtect", ".themida": "Themida",
}

type peImage struct {
	b        []byte
	f        *pe.File
	headers  uint64 // SizeOfHeaders: RVAs below it map to the same file offset
	sections []*pe.Section
}

// offset maps an RVA to a file offset holding n bytes, or false.
func (p *peImage) offset(rva, n uint64) (uint64, bool) {
	inFile := func(off uint64) bool { return off+n >= off && off+n <= uint64(len(p.b)) }
	if rva < p.headers {
		return rva, rva+n <= p.headers && inFile(rva)
	}
	for _, s := range p.sections {
		va, raw := uint64(s.VirtualAddress), uint64(s.Size)
		if rva >= va && rva+n <= va+raw && rva+n >= rva {
			off := uint64(s.Offset) + (rva - va)
			return off, inFile(off)
		}
	}
	return 0, false
}

func (p *peImage) at(rva, n uint64) []byte {
	off, ok := p.offset(rva, n)
	if !ok {
		return nil
	}
	return p.b[off : off+n]
}

// cstring reads a NUL-terminated string at rva, at most 512 bytes (pefile's
// MAX_IMPORT_NAME_LENGTH is 0x200); "" when unreadable or unterminated.
func (p *peImage) cstring(rva uint64) string {
	off, ok := p.offset(rva, 1)
	if !ok {
		return ""
	}
	rest := p.b[off:min(uint64(len(p.b)), off+512)]
	i := bytes.IndexByte(rest, 0)
	if i <= 0 {
		return ""
	}
	return string(rest[:i])
}

// coffSymbolOffset is the file offset of the COFF header's
// PointerToSymbolTable (4 bytes; NumberOfSymbols follows), found through the
// DOS header's e_lfanew; false when the file is too short to hold them.
func coffSymbolOffset(b []byte) (int64, bool) {
	if len(b) < 0x40 {
		return 0, false
	}
	// "PE\0\0", then Machine, NumberOfSections and TimeDateStamp: 4 + 8 bytes.
	off := int64(binary.LittleEndian.Uint32(b[0x3c:])) + 4 + 8
	return off, off+8 <= int64(len(b))
}

// noSymbols serves b with the COFF header's PointerToSymbolTable and
// NumberOfSymbols (8 bytes at sym) read as zero.
type noSymbols struct {
	b   []byte
	sym int64
}

func (r noSymbols) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(r.b)) {
		return 0, io.EOF
	}
	n := copy(p, r.b[off:])
	for i := max(off, r.sym); i < min(off+int64(n), r.sym+8); i++ {
		p[i-off] = 0
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// parsePE is debug/pe over b. debug/pe reads the COFF symbol and string table
// from the header's PointerToSymbolTable and refuses the whole file when that
// points outside it, and UPX copies the field from the file it packs: every
// UPX-packed PE built with symbols (an unstripped gcc/mingw build, any Go
// PE) dangles, because the packed file is smaller. Cherry never reads
// symbols, so on failure it parses again with both fields zeroed (overlay()
// then sees no symbol table either, which for a dangling pointer is what it
// would have concluded anyway). Not done up front: without the string table
// the "/N" long section names of a normal unstripped PE cannot be resolved,
// and the parse would fail.
func parsePE(b []byte) (*pe.File, error) {
	f, err := pe.NewFile(bytes.NewReader(b))
	if err == nil {
		return f, nil
	}
	off, ok := coffSymbolOffset(b)
	if !ok {
		return nil, err
	}
	return pe.NewFile(noSymbols{b, off})
}

func analyzePE(b []byte) *Info {
	f, err := parsePE(b)
	if err != nil {
		return nil
	}
	p := &peImage{b: b, f: f, sections: f.Sections}
	x := &PE{
		Machine:   machineName(f.Machine),
		DLL:       f.Characteristics&pe.IMAGE_FILE_DLL != 0,
		Timestamp: f.TimeDateStamp,
		Imports:   []Import{},
	}
	info := &Info{PE: x, Sections: []Section{}, SectionCount: len(f.Sections)}
	var dirs []pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		info.Format = "PE32"
		p.headers = uint64(oh.SizeOfHeaders)
		x.Subsystem, x.EntryPoint = subsystemName(oh.Subsystem), oh.AddressOfEntryPoint
		dirs = oh.DataDirectory[:min(int(oh.NumberOfRvaAndSizes), len(oh.DataDirectory))]
	case *pe.OptionalHeader64:
		info.Format = "PE32+"
		p.headers = uint64(oh.SizeOfHeaders)
		x.Subsystem, x.EntryPoint = subsystemName(oh.Subsystem), oh.AddressOfEntryPoint
		dirs = oh.DataDirectory[:min(int(oh.NumberOfRvaAndSizes), len(oh.DataDirectory))]
	default:
		return nil // a COFF object file, not an image
	}
	dir := func(i int) pe.DataDirectory {
		if i < len(dirs) {
			return dirs[i]
		}
		return pe.DataDirectory{}
	}

	sb := newSectionBytes(b)
	firstData := uint64(len(b))
	for i, s := range f.Sections {
		if s.Size > 0 && uint64(s.Offset) < firstData {
			firstData = uint64(s.Offset)
		}
		if ep := uint64(x.EntryPoint); x.EntrySection == "" && ep >= uint64(s.VirtualAddress) &&
			ep < uint64(s.VirtualAddress)+uint64(max(s.VirtualSize, s.Size)) {
			x.EntrySection = clean(s.Name)
		}
		if i >= maxSections {
			continue
		}
		raw := sb.span(uint64(s.Offset), uint64(s.Size))
		sec := Section{
			Name: clean(s.Name), VirtualSize: uint64(s.VirtualSize), RawSize: uint64(len(raw)),
			Entropy: sb.entropy(raw),
			Exec:    s.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE != 0,
			Write:   s.Characteristics&pe.IMAGE_SCN_MEM_WRITE != 0,
		}
		info.Sections = append(info.Sections, sec)
		if name, ok := packerSections[strings.ToLower(strings.TrimRight(s.Name, "\x00"))]; ok {
			info.Packer = append(info.Packer, "section "+quote(sec.Name)+" ("+name+")")
		}
		if h := highEntropyHint(sec); h != "" {
			info.Packer = append(info.Packer, h)
		}
	}
	if firstData < uint64(len(b)) { // the window is anchored on a section's raw data
		from := firstData - min(firstData, upxPEBefore)
		if hasUPXMagic(b, from, from+upxPEWindow) {
			info.Packer = append(info.Packer, `"UPX!" header magic`)
		}
	}

	d := dir(pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
	x.DotNet = d.VirtualAddress != 0 && d.Size != 0
	d = dir(pe.IMAGE_DIRECTORY_ENTRY_SECURITY) // VirtualAddress is a file offset here
	x.Authenticode = d.VirtualAddress != 0 && d.Size != 0
	if va := dir(pe.IMAGE_DIRECTORY_ENTRY_EXPORT).VirtualAddress; va != 0 {
		if e := p.at(uint64(va), 40); e != nil {
			x.Exports = binary.LittleEndian.Uint32(e[0x14:]) // NumberOfFunctions
		}
	}
	p.imports(x, uint64(dir(pe.IMAGE_DIRECTORY_ENTRY_IMPORT).VirtualAddress), info.Format == "PE32+")
	x.Overlay = p.overlay(dirs)
	return info
}

// imports walks the import directory (IMAGE_IMPORT_DESCRIPTOR, 20 bytes
// each, ended by an all-zero one) and computes the imphash.
//
// imphash is Mandiant's import hash ("Tracking Malware with Import
// Hashing", 2014) as pefile's PE.get_imphash computes it (pefile commit
// f99b40be): for each import in file order, "<dll>.<func>" lower-cased,
// where <dll> loses a final ".dll", ".ocx" or ".sys", joined with "," and
// MD5'd. An import by ordinal is named through pefile's frozen imphash
// tables: ws2_32.dll and wsock32.dll via ws2_32Ordinals, oleaut32.dll via
// oleaut32Ordinals, each matched on the whole lower-cased DLL name; any
// other DLL, or an ordinal its table lacks, is "ord<N>", exactly like
// pefile. Imports whose name cannot be read are skipped, and a walk cut by
// maxImportDLLs or maxImportSymbols gets no imphash.
func (p *peImage) imports(x *PE, rva uint64, pe64 bool) {
	if rva == 0 {
		x.ImphashNote = "no import directory"
		return
	}
	thunkSize, ordFlag := uint64(4), uint64(1)<<31
	if pe64 {
		thunkSize, ordFlag = 8, uint64(1)<<63
	}
	var parts []string
	cut, walked := "", 0
outer:
	for i := uint64(0); ; i++ {
		if i == maxImportDLLs {
			cut = "over " + strconv.Itoa(maxImportDLLs) + " import descriptors"
			break
		}
		d := p.at(rva+20*i, 20)
		if d == nil || bytes.Equal(d, make([]byte, 20)) {
			break
		}
		oft, nameRVA, ft := binary.LittleEndian.Uint32(d), binary.LittleEndian.Uint32(d[12:]), binary.LittleEndian.Uint32(d[16:])
		dll := p.cstring(uint64(nameRVA))
		if dll == "" {
			continue
		}
		x.ImportDLLs++
		lib := strings.ToLower(dll)
		dllLower := lib
		if j := strings.LastIndexByte(lib, '.'); j >= 0 {
			if ext := lib[j+1:]; ext == "dll" || ext == "ocx" || ext == "sys" {
				lib = lib[:j]
			}
		}
		imp := Import{DLL: clean(dll), Funcs: []string{}}
		thunk := uint64(oft)
		if thunk == 0 {
			thunk = uint64(ft)
		}
		for j := uint64(0); thunk != 0; j++ {
			if walked == maxImportSymbols { // thunks with unreadable names count too
				cut = "over " + strconv.Itoa(maxImportSymbols) + " import thunks"
				break outer
			}
			walked++
			e := p.at(thunk+thunkSize*j, thunkSize)
			if e == nil {
				break
			}
			v := uint64(binary.LittleEndian.Uint32(e))
			if pe64 {
				v = binary.LittleEndian.Uint64(e)
			}
			if v == 0 {
				break
			}
			var fn string
			if v&ordFlag != 0 {
				ord := uint16(v)
				switch dllLower {
				case "ws2_32.dll", "wsock32.dll":
					fn = ws2_32Ordinals[ord]
				case "oleaut32.dll":
					fn = oleaut32Ordinals[ord]
				}
				if fn == "" {
					fn = "ord" + strconv.Itoa(int(ord))
				}
			} else if fn = p.cstring(v&0x7fffffff + 2); fn == "" { // skip the 2-byte hint
				continue
			}
			x.ImportFuncs++
			imp.Count++
			if len(imp.Funcs) < maxShownFuncs {
				imp.Funcs = append(imp.Funcs, clean(fn))
			}
			parts = append(parts, lib+"."+strings.ToLower(fn))
		}
		if len(x.Imports) < maxShownDLLs {
			x.Imports = append(x.Imports, imp)
		}
	}
	switch {
	case cut != "":
		x.ImphashNote = "not computed: " + cut
	case len(parts) == 0:
		x.ImphashNote = "no imports"
	default:
		sum := md5.Sum([]byte(strings.Join(parts, ",")))
		x.Imphash = hex.EncodeToString(sum[:])
	}
}

// overlay follows pefile's get_overlay_data_start_offset (default
// include_certificate=True, so a signature is overlay): the data ends at
// the furthest of SizeOfHeaders, the COFF symbol + string table, each
// section's raw data and each data directory but the security one, counting
// only extents inside the file. A section that starts inside the file and
// ends past it means a truncated file: -1, unknown.
func (p *peImage) overlay(dirs []pe.DataDirectory) int64 {
	size := uint64(len(p.b))
	end := uint64(0)
	grow := func(off, n uint64) {
		if e := off + n; e >= off && e <= size && e > end {
			end = e
		}
	}
	if sym := uint64(p.f.PointerToSymbolTable); sym != 0 {
		tab := sym + 18*uint64(p.f.NumberOfSymbols)
		if tab+4 <= size && tab >= sym {
			grow(sym, tab-sym+uint64(binary.LittleEndian.Uint32(p.b[tab:])))
		}
	}
	grow(0, p.headers)
	for _, s := range p.sections {
		off, n := uint64(s.Offset), uint64(s.Size)
		if off < size && size < off+n {
			return -1
		}
		grow(off, n)
	}
	for i, d := range dirs {
		if i == pe.IMAGE_DIRECTORY_ENTRY_SECURITY || d.VirtualAddress == 0 {
			continue
		}
		if off, ok := p.offset(uint64(d.VirtualAddress), 0); ok {
			grow(off, uint64(d.Size))
		}
	}
	if size > end {
		return int64(size - end)
	}
	return 0
}

func machineName(m uint16) string {
	switch m {
	case pe.IMAGE_FILE_MACHINE_I386:
		return "i386"
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "x86-64"
	case pe.IMAGE_FILE_MACHINE_ARM:
		return "ARM"
	case pe.IMAGE_FILE_MACHINE_ARMNT:
		return "ARM Thumb-2"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "ARM64"
	}
	return "0x" + strconv.FormatUint(uint64(m), 16)
}

func subsystemName(s uint16) string {
	switch s {
	case pe.IMAGE_SUBSYSTEM_NATIVE:
		return "native (driver)"
	case pe.IMAGE_SUBSYSTEM_WINDOWS_GUI:
		return "Windows GUI"
	case pe.IMAGE_SUBSYSTEM_WINDOWS_CUI:
		return "Windows console"
	case pe.IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:
		return "Windows CE GUI"
	case pe.IMAGE_SUBSYSTEM_EFI_APPLICATION:
		return "EFI application"
	case pe.IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER:
		return "EFI boot service driver"
	case pe.IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER:
		return "EFI runtime driver"
	case pe.IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION:
		return "Windows boot application"
	}
	return "other (" + strconv.Itoa(int(s)) + ")"
}
