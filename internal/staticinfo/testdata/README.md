# staticinfo fixtures: real UPX output

Four small files, 21 KiB in all, so the packer hints are tested against what a
real packer wrote and not against layouts guessed from its source. The
programs are harmless (each prints one line and exits) and the tests only read
the files. The `.bin` names and mode 0644 keep anything from treating them as
programs. They are used by `../upx_test.go`.

| File | What it is | Bytes | sha256 |
|---|---|---:|---|
| `tiny-pe64.bin` | PE32+ before packing: the control, and the input of the next row | 6729 | `c691ca1dc82970e21bb13554a65df0517f373c5643666ff6e548316059afb109` |
| `tiny-pe64.upx.bin` | `tiny-pe64.bin` packed | 5193 | `58f6654b89f685eebe5b26e8c7d2140027a5ef02b2b3bf78f599c98c19105346` |
| `tiny-pe32.upx.bin` | 32-bit PE packed | 5253 | `3c53664cafff59918fb9a6cc43f48d170a3a8770b1da510f703f0fb2de6bc2b1` |
| `tiny-elf64.upx.bin` | static x86-64 ELF packed | 4484 | `67e8699625bf19ec05adc33e131ef644bb078294a6f578b4bcc0cabef22edbbd` |

## How they were made

The packer is UPX 5.3.1, the official release asset `upx-5.3.1-amd64_linux.tar.xz`
from <https://github.com/upx/upx/releases/tag/v5.3.1> (published 2026-11-26),
sha256 `a559745c9de96101f77cab4a71c396556181b748fcade73e51cc5a6268dcecad`,
the digest GitHub lists for that asset. Every file was packed with the default
options and nothing else: `upx -q -o <out> <in>`. `upx -t` reports OK for the
three packed files, and packing the same input again gives the same bytes.

The inputs, built from the two programs below. Only `tiny-pe64.bin` is kept;
the sha256 of the other two identifies them. A rebuild is not byte-identical
(the linker stamps the build time into the PE header), so re-pack the kept
input to reproduce a `.upx.bin`, do not rebuild it.

| Input | Built with | sha256 |
|---|---|---|
| `tiny-pe64.bin` (was `tiny64.exe`) | `x86_64-w64-mingw32-gcc -Os -nostdlib -nostartfiles -Wl,-e,start -o tiny64.exe tiny.c -lkernel32` (GCC 16.2.0) | as above |
| `tiny32.exe` | `i686-w64-mingw32-gcc -Os -nostdlib -nostartfiles -Wl,-e,_start -o tiny32.exe tiny.c -lkernel32` (GCC 16.2.0) | `64f990d0b5210d4be413a8ebf6e8a86ce4aa388c29a948d77985f2997118e422` |
| `tinyelf64` | `gcc -Os -static -nostdlib -ffreestanding -fno-stack-protector -fno-pie -no-pie -s -o tinyelf64 tinyelf.c` (GCC 16.2.1) | `68632b5f933f26f4fd4b312622d17c108f9c48bafe39221142e27aabccc9871a` |

The PEs are deliberately not stripped. UPX copies the COFF header's
`PointerToSymbolTable` and `NumberOfSymbols` from its input, so the packed PEs
point at a symbol table past their own end, as every real UPX-packed PE built
with symbols does. `debug/pe` refuses such a file; the test named for it in
`../upx_test.go` is why these inputs carry symbols.

`tiny.c`:

```c
/* A benign Windows program with no C runtime: prints one line and exits. */
#include <windows.h>

void start(void) {
    static const char msg[] =
        "Cherry staticinfo fixture: a benign program that only prints this line.\r\n";
    DWORD n;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), msg, sizeof msg - 1, &n, NULL);
    ExitProcess(0);
}
```

`tinyelf.c`:

```c
/* A benign freestanding Linux program: writes one line and exits. Raw
 * syscalls, no libc, so it builds as a static ELF for x86 and x86-64. */
#if defined(__x86_64__)
static long sys3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}
#define SYS_WRITE 1
#define SYS_EXIT 60
#else
static long sys3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "b"(a), "c"(b), "d"(c) : "memory");
    return r;
}
#define SYS_WRITE 4
#define SYS_EXIT 1
#endif

void _start(void) {
    static const char msg[] = "Cherry staticinfo fixture: a benign program that only prints this line.\n";
    sys3(SYS_WRITE, 1, (long)msg, sizeof msg - 1);
    sys3(SYS_EXIT, 0, 0, 0);
    for (;;) {
    }
}
```

## What the real output looks like

Read from these files and from the other packed files made during the check,
45 in all (31 PE, 14 ELF), plus the `upx` binary of the release itself. They
cover PE32 and PE32+ executables and DLLs, C builds with and without symbols
or resources, Go programs, and ELF for i386 and x86-64 (static, musl, and
dynamic glibc PIE), packed with the default options, `--best`, `--lzma`,
`--best --lzma` and `--ultra-brute`.

- PE: three sections, `UPX0` (raw size 0), `UPX1`, and `UPX2` or `.rsrc`. The
  5-byte version string `5.31\0` and then `UPX!` start where the section table
  ends. In all 15 PE32 files `UPX!` is at 0x1f5, inside `SizeOfHeaders`
  (0x200); in all 16 PE32+ files it is at 0x205, five bytes past
  `SizeOfHeaders`, in the first bytes of `UPX1`'s raw data. A search that
  stopped at `SizeOfHeaders` missed every 64-bit one.
- ELF: no section headers, so `debug/elf` sees only segments.
  `tiny-elf64.upx.bin` has two PT_LOAD, two PT_NOTE (their data, copied by UPX,
  at 0x158 and 0x180) and PT_GNU_STACK; the 4-byte `l_checksum` is at 0x1b0 and
  `UPX!` at 0x1b4. Elsewhere it is at 0x124 (i386), 0x154 (musl), 0x188 (Go),
  0x21c (glibc PIE) and 0xec (the release's `upx` binary), so the first 4 KiB
  of the file hold all of them.

## Not covered

MPRESS: no MPRESS packer was available from a source that could be checked, so
there is no MPRESS fixture, and the `.MPRESS1`/`.MPRESS2` entries of the
section-name table in `../pe.go` have no test. Also untested: UPX on the other
formats it supports (ARM, PowerPC, Mach-O and the rest).
