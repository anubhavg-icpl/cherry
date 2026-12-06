// elf.go: ELF headers, sections, interpreter and DT_NEEDED via debug/elf.
// An ELF with no section headers (UPX-packed ones, hand-stripped ones) is
// described by its PT_LOAD segments instead, so the high-entropy hint
// still sees the code.
package staticinfo

import (
	"bytes"
	"debug/elf"
	"strconv"
	"strings"
)

func analyzeELF(b []byte) *Info {
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	x := &ELF{
		Machine: strings.TrimPrefix(f.Machine.String(), "EM_"),
		Type:    strings.TrimPrefix(f.Type.String(), "ET_"),
		Needed:  []string{},
	}
	info := &Info{ELF: x, Format: "ELF32", Sections: []Section{}}
	if f.Class == elf.ELFCLASS64 {
		info.Format = "ELF64"
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP && x.Interpreter == "" {
			buf := make([]byte, min(p.Filesz, 256))
			n, _ := p.ReadAt(buf, 0)
			x.Interpreter = clean(string(bytes.TrimRight(buf[:n], "\x00")))
		}
	}
	x.Static = x.Interpreter == ""
	x.Stripped = f.Section(".symtab") == nil
	if needed, err := f.DynString(elf.DT_NEEDED); err == nil {
		for _, n := range needed[:min(len(needed), maxNeeded)] {
			x.Needed = append(x.Needed, clean(n))
		}
	}

	sb := newSectionBytes(b)
	firstData := uint64(upxELFWindow)
	add := func(s Section) {
		info.Sections = append(info.Sections, s)
		if h := highEntropyHint(s); h != "" {
			info.Packer = append(info.Packer, h)
		}
	}
	for _, s := range f.Sections {
		if s.Type == elf.SHT_NULL {
			continue
		}
		info.SectionCount++
		if s.Type != elf.SHT_NOBITS && s.Offset > 0 && s.Offset < firstData {
			firstData = s.Offset
		}
		if len(info.Sections) == maxSections {
			continue
		}
		var raw []byte
		if s.Type != elf.SHT_NOBITS { // .bss has no bytes in the file
			raw = sb.span(s.Offset, s.FileSize)
		}
		add(Section{
			Name: clean(s.Name), VirtualSize: s.Size, RawSize: uint64(len(raw)), Entropy: sb.entropy(raw),
			Exec: s.Flags&elf.SHF_EXECINSTR != 0, Write: s.Flags&elf.SHF_WRITE != 0,
		})
	}
	if info.SectionCount == 0 {
		for i, p := range f.Progs {
			if p.Type != elf.PT_LOAD {
				continue
			}
			info.SectionCount++
			if len(info.Sections) == maxSections {
				continue
			}
			raw := sb.span(p.Off, p.Filesz)
			add(Section{
				Name: "segment " + strconv.Itoa(i) + " (PT_LOAD)", VirtualSize: p.Memsz, RawSize: uint64(len(raw)),
				Entropy: sb.entropy(raw), Exec: p.Flags&elf.PF_X != 0, Write: p.Flags&elf.PF_W != 0,
			})
		}
	}
	if hasUPXMagic(b, 0, firstData) {
		info.Packer = append(info.Packer, `"UPX!" header magic`)
	}
	return info
}
