// Package staticinfo reads a submitted PE or ELF without running it: the
// "Static information" an analyst checks first (format, sections and their
// entropy, imports and imphash, interpreter, packer hints). Stdlib only
// (debug/pe, debug/elf, crypto/md5): no new dependency for hostile input.
//
// Invariants:
//   - The bytes are attacker-controlled. Analyze never panics (it recovers
//     around debug/pe and debug/elf, which have panicked on fuzzed input),
//     caps every count and string (the max* constants), and bounds work by
//     the input size: inputs over MaxInput are refused, section entropy
//     reads at most entropyBudget times the input, import walks stop at
//     maxImportSymbols. Anything neither PE nor ELF, or not parseable as
//     one, is nil: no card, not an error.
//   - Info is a wire contract: web/samplefiles.go records it as the
//     host-written "static" event (guestapi.hostOnly) and
//     analysis/static.go renders it. Change all three together.
//   - Packer hints are evidence strings, not verdicts: a UPX-style section
//     name, the "UPX!" header magic, or an executable section of high
//     entropy. analysis tags them T1027.002 at a suspicious-only weight.
package staticinfo

import (
	"bytes"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxInput: larger inputs are not analysed. Submitted files are already
// capped at guestapi.MaxDrop (32 MiB); this keeps Analyze safe on its own.
const MaxInput = 64 << 20

const (
	maxSections      = 96   // sections (or ELF segments) reported
	maxNameLen       = 96   // runes kept of any name taken from the file
	maxImportDLLs    = 1024 // import descriptors walked
	maxImportSymbols = 8192 // imported functions walked, over all DLLs
	maxShownDLLs     = 48   // DLLs listed in Info.Imports
	maxShownFuncs    = 24   // function names listed per DLL
	maxNeeded        = 64   // ELF DT_NEEDED entries listed
	// entropyBudget: section entropy reads at most this many times the
	// input; overlapping sections (a crafted table can map the whole file
	// 96 times) then get Entropy -1 instead of quadratic work.
	entropyBudget = 2
	// highEntropy over at least minEntropyBytes: compressed or encrypted
	// code. Plain compiled code sits around 6-6.8; a section of fewer
	// bytes cannot show a meaningful byte distribution.
	highEntropy     = 7.2
	minEntropyBytes = 1024
)

// Info is the recorded "static" event.
type Info struct {
	SHA256   string    `json:"SHA256"`   // set by the caller: the stored content's hash, what analysis joins on
	Format   string    `json:"Format"`   // "PE32" | "PE32+" | "ELF32" | "ELF64"
	Size     int64     `json:"Size"`     // bytes analysed
	Entropy  float64   `json:"Entropy"`  // whole file, bits per byte (0-8)
	Sections []Section `json:"Sections"` // at most maxSections; ELF without section headers: its PT_LOAD segments
	// SectionCount is how many the file declares (may exceed len(Sections)).
	SectionCount int      `json:"SectionCount"`
	Packer       []string `json:"Packer,omitempty"` // packer hints, each its evidence
	PE           *PE      `json:"PE,omitempty"`
	ELF          *ELF     `json:"ELF,omitempty"`
}

// Section is one section (or, for an ELF without sections, one segment).
type Section struct {
	Name        string  `json:"Name"`
	VirtualSize uint64  `json:"VirtualSize"`
	RawSize     uint64  `json:"RawSize"` // bytes in the file (clipped to it)
	Entropy     float64 `json:"Entropy"` // -1: not computed (entropyBudget spent)
	Exec        bool    `json:"Exec"`
	Write       bool    `json:"Write"`
}

// PE is what only a PE has.
type PE struct {
	Machine      string `json:"Machine"`   // "x86-64", "i386", ... or "0x...."
	Subsystem    string `json:"Subsystem"` // "Windows GUI", "Windows console", ...
	DLL          bool   `json:"DLL"`
	DotNet       bool   `json:"DotNet"`    // a CLR header (data directory 14) is present
	Timestamp    uint32 `json:"Timestamp"` // COFF TimeDateStamp, Unix seconds; linkers may write 0 or fake it
	EntryPoint   uint32 `json:"EntryPoint"`
	EntrySection string `json:"EntrySection,omitempty"`
	// Overlay: bytes past everything the headers describe (pefile's
	// get_overlay_data_start_offset); an Authenticode signature counts.
	// -1: a section runs past the end of the file (truncated), unknown.
	Overlay      int64    `json:"Overlay"`
	Imports      []Import `json:"Imports"`      // at most maxShownDLLs
	ImportDLLs   int      `json:"ImportDLLs"`   // walked
	ImportFuncs  int      `json:"ImportFuncs"`  // walked
	Imphash      string   `json:"Imphash"`      // "" when not computed: see ImphashNote
	ImphashNote  string   `json:"ImphashNote"`  // why Imphash is "", or ""
	Exports      uint32   `json:"Exports"`      // NumberOfFunctions of the export directory, as declared
	Authenticode bool     `json:"Authenticode"` // the security directory is non-empty; the signature is NOT validated
}

// Import is one DLL's imports, in file order.
type Import struct {
	DLL   string   `json:"DLL"`
	Funcs []string `json:"Funcs"` // at most maxShownFuncs; "ord<N>" for an unresolved ordinal
	Count int      `json:"Count"`
}

// ELF is what only an ELF has.
type ELF struct {
	Machine     string   `json:"Machine"` // "X86_64", "AARCH64", ...
	Type        string   `json:"Type"`    // "EXEC" | "DYN" | "REL" | "CORE" | ...
	Interpreter string   `json:"Interpreter,omitempty"`
	Static      bool     `json:"Static"`   // no PT_INTERP: the kernel runs it directly
	Stripped    bool     `json:"Stripped"` // no .symtab section
	Needed      []string `json:"Needed"`   // DT_NEEDED, at most maxNeeded
}

// Analyze returns the static information of b, or nil when b is neither a
// PE nor an ELF it can parse. It never panics.
func Analyze(b []byte) (info *Info) {
	if len(b) > MaxInput {
		return nil
	}
	defer func() {
		if recover() != nil {
			info = nil
		}
	}()
	switch {
	case bytes.HasPrefix(b, []byte("MZ")):
		info = analyzePE(b)
	case bytes.HasPrefix(b, []byte("\x7fELF")):
		info = analyzeELF(b)
	}
	if info != nil {
		info.Size = int64(len(b))
		info.Entropy = entropy(b)
	}
	return info
}

// entropy is Shannon entropy in bits per byte, rounded to 3 decimals.
func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var n [256]int
	for _, c := range b {
		n[c]++
	}
	h, total := 0.0, float64(len(b))
	for _, k := range n {
		if k > 0 {
			p := float64(k) / total
			h -= p * math.Log2(p)
		}
	}
	return math.Round(h*1000) / 1000
}

// sectionBytes reads sections against a budget (entropyBudget).
type sectionBytes struct {
	b    []byte
	left int
}

func newSectionBytes(b []byte) *sectionBytes {
	return &sectionBytes{b: b, left: entropyBudget * len(b)}
}

// span returns the file bytes [off, off+n) clipped to the file.
func (s *sectionBytes) span(off, n uint64) []byte {
	if off >= uint64(len(s.b)) {
		return nil
	}
	end := off + n
	if end > uint64(len(s.b)) || end < off {
		end = uint64(len(s.b))
	}
	return s.b[off:end]
}

// entropy of a span, or -1 once the budget is spent.
func (s *sectionBytes) entropy(p []byte) float64 {
	if len(p) > s.left {
		return -1
	}
	s.left -= len(p)
	return entropy(p)
}

// highEntropyHint is the packer hint for an executable section, or "".
func highEntropyHint(s Section) string {
	if s.Exec && s.RawSize >= minEntropyBytes && s.Entropy > highEntropy {
		return "executable section " + quote(s.Name) + " has entropy " + strconv.FormatFloat(s.Entropy, 'f', 2, 64) + " (compressed or encrypted code)"
	}
	return ""
}

// clean makes a name taken from the file printable and bounded: invalid
// UTF-8 and control characters become '?', at most maxNameLen runes.
func clean(s string) string {
	s = strings.TrimRight(s, "\x00")
	var out strings.Builder
	n := 0
	for _, r := range s {
		if n == maxNameLen {
			out.WriteString("...")
			break
		}
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			r = '?'
		}
		out.WriteRune(r)
		n++
	}
	return out.String()
}

func quote(s string) string { return `"` + s + `"` }
