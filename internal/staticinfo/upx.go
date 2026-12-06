// upx.go: where UPX writes its "UPX!" pack header, and the one search that
// looks for it.
//
// The hint is "UPX!" inside a small window, never anywhere in the file: a
// program that merely mentions the string (Cherry's own test binary does)
// must not look packed. The windows follow UPX's layout as observed in real
// UPX 5.3.1 output (testdata/README.md) and as its source writes it (src/ of
// the upx-5.3.1 release):
//
//   - ELF: the header's magic is l_info.l_magic, which sits right after the
//     program headers (p_lx_elf.cpp:3328 reads it at &phdri[e_phnum]) and the
//     PT_NOTE data UPX copies up front. Observed at file offsets 0x124
//     (linux/i386), 0x154, 0x188, 0x1b4 (amd64) and 0x21c (amd64 PIE), so the
//     window is the first 4 KiB, or up to the first section when the file has
//     section headers (UPX's output has none).
//   - PE: the 5-byte version string ("5.31\x00") then "UPX!" start where the
//     section table ends. UPX puts as much of that ident + header as fits in
//     the gap before the first section's raw data and the rest at the start of
//     that data (pefile.cpp:2715-2724, "identsplit"). Observed: with UPX's
//     three sections the table ends at 0x1f0 for PE32, so "UPX!" is at 0x1f5,
//     inside SizeOfHeaders (0x200); for PE32+ it ends at 0x200, exactly
//     SizeOfHeaders, so "UPX!" is at 0x205, in the raw data of UPX1. A window
//     that ended at SizeOfHeaders therefore never saw a 64-bit UPX PE's
//     magic. UPX's own unpacker looks 1024 bytes from 64 before the first
//     raw data (pefile.cpp:3406, PeFile::canUnpack0); this window is the same.
package staticinfo

import "bytes"

const (
	upxELFWindow = 4096 // ELF: bytes from the start of the file
	upxPEBefore  = 64   // PE: bytes before the first section's raw data...
	upxPEWindow  = 1024 // ...and how many are searched from there
)

// hasUPXMagic reports whether "UPX!" occurs in b[from:to]; both ends are
// clamped to b.
func hasUPXMagic(b []byte, from, to uint64) bool {
	to = min(to, uint64(len(b)))
	return from < to && bytes.Contains(b[from:to], []byte("UPX!"))
}
