// static.go: "Static information" (headers, sections, imports, packer
// hints) of a submitted PE/ELF, from the HOST-written "static" event
// (internal/web samplefiles.go, format staticinfo.Info).
//
// Why an event joined by SHA-256 and not fields on the "samplefile" event:
// it describes content, like "yara" and "capa", so withContent puts it on
// every card holding those bytes (the submitted file, and a copy the
// sample drops of itself) through the same join, and the samplefile wire
// contract stays as it is. It is shown whatever the replay position; the
// card it joins onto still appears at its own time.
//
// Rendering reuses the card: a Fields line, Detail rows grouped under
// "Static: ..." headings (the UI's Details dialog and the HTML report both
// render groups), and a Summary line for the AI verdict.
//
// Unlike capa (what code COULD do: kept out of the verdict), packing is a
// fact of the submitted bytes, so packer hints tag T1027.002 Software
// Packing. Its weight (2) is suspicious alone and never malicious alone:
// installers and legitimate tools are packed too.
package analysis

import (
	"strconv"
	"strings"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/staticinfo"
)

const (
	groupStatic   = "Static (host, not run)"
	groupSections = "Static: sections"
	groupImports  = "Static: imports"
)

func entropyText(e float64) string {
	if e < 0 {
		return "?"
	}
	return strconv.FormatFloat(e, 'f', 2, 64)
}

func withStatic(c Card, s staticinfo.Info) Card {
	var imports []KV // listed after the sections
	row := func(g, k, v string) {
		kv := KV{Key: k, Value: trunc(v, guestStrMax), Group: g}
		if g == groupImports {
			imports = append(imports, kv)
		} else {
			c.Detail = append(c.Detail, kv)
		}
	}
	head := s.Format
	switch {
	case s.PE != nil:
		p := s.PE
		head += " " + p.Machine + ", " + p.Subsystem
		kind := "executable"
		if p.DLL {
			kind = "DLL"
		}
		if p.DotNet {
			kind += ", .NET (CLR header)"
			head += ", .NET"
		}
		row(groupStatic, "Format", s.Format+" ("+p.Machine+"), "+kind)
		row(groupStatic, "Subsystem", p.Subsystem)
		stamp := "not set (0)"
		if p.Timestamp != 0 {
			stamp = time.Unix(int64(p.Timestamp), 0).UTC().Format(time.RFC3339) + " (linkers can fake it)"
		}
		row(groupStatic, "Compiled", stamp)
		ep := "0x" + strconv.FormatUint(uint64(p.EntryPoint), 16)
		if p.EntrySection != "" {
			ep += " in " + p.EntrySection
		}
		row(groupStatic, "Entry point", ep)
		overlay := strconv.FormatInt(p.Overlay, 10) + " bytes"
		if p.Overlay < 0 {
			overlay = "unknown (a section runs past the end of the file: truncated?)"
		}
		row(groupStatic, "Overlay", overlay)
		sig := "absent"
		if p.Authenticode {
			sig = "present (NOT validated)"
		}
		row(groupStatic, "Authenticode", sig)
		row(groupStatic, "Exports", strconv.FormatUint(uint64(p.Exports), 10))
		row(groupStatic, "Imports", strconv.Itoa(p.ImportFuncs)+" functions from "+strconv.Itoa(p.ImportDLLs)+" DLLs")
		imphash := p.Imphash
		if imphash == "" {
			imphash = p.ImphashNote
		} else {
			head += ", imphash " + imphash
		}
		row(groupStatic, "Imphash", imphash)
		for _, imp := range p.Imports {
			v := strings.Join(imp.Funcs, ", ")
			if more := imp.Count - len(imp.Funcs); more > 0 {
				v += ", ... (+" + strconv.Itoa(more) + ")"
			}
			row(groupImports, imp.DLL, v)
		}
		if n := p.ImportDLLs - len(p.Imports); n > 0 {
			row(groupImports, "...", strconv.Itoa(n)+" more DLLs not listed")
		}
	case s.ELF != nil:
		e := s.ELF
		head += " " + e.Machine + " " + e.Type
		row(groupStatic, "Format", s.Format+" ("+e.Machine+"), "+e.Type)
		link := "static (no interpreter)"
		if !e.Static {
			link = "dynamic, interpreter " + e.Interpreter
		}
		head += ", " + strings.SplitN(link, " ", 2)[0]
		row(groupStatic, "Linking", link)
		syms := "present (.symtab)"
		if e.Stripped {
			syms = "stripped (no .symtab)"
			head += ", stripped"
		}
		row(groupStatic, "Symbols", syms)
		for _, n := range e.Needed {
			row(groupImports, "Needed", n)
		}
	default:
		return c
	}
	row(groupStatic, "File entropy", entropyText(s.Entropy))
	row(groupStatic, "Sections", strconv.Itoa(s.SectionCount))
	for _, h := range s.Packer {
		row(groupStatic, "Packer hint", h)
	}
	for _, sec := range s.Sections {
		flags := ""
		if sec.Exec {
			flags += ", executable"
		}
		if sec.Write {
			flags += ", writable"
		}
		row(groupSections, sec.Name, "virtual "+strconv.FormatUint(sec.VirtualSize, 10)+", raw "+
			strconv.FormatUint(sec.RawSize, 10)+", entropy "+entropyText(sec.Entropy)+flags)
	}
	c.Detail = append(c.Detail, imports...)
	head += ", " + strconv.Itoa(s.SectionCount) + " sections"
	c.Fields = append(c.Fields, KV{Key: "Static", Value: trunc(head, cardValueMax)})
	c.Summary += "Static: " + trunc(head, guestStrMax) + "\n"
	if len(s.Packer) > 0 {
		why := trunc(strings.Join(s.Packer, "; "), 200)
		c.Fields = append(c.Fields, KV{Key: "Packed?", Value: trunc(why, cardValueMax)})
		c.Summary += "Packer hints: " + why + "\n"
		c.Tags = append(c.Tags, tPacking.tag(why))
	}
	return c
}
