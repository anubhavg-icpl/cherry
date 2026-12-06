//go:build windows

// memdump_windows.go: read a process's memory for memdump.go, from the Win32
// docs: OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ), a
// VirtualQueryEx walk of the whole user address space, GetMappedFileNameW
// for the module behind each MEM_IMAGE region (so planRegions can leave
// out %SystemRoot%'s modules), then ReadProcessMemory of the planned
// regions in chunks. The agent is LocalSystem: it can open any process
// except protected ones (PPL), which simply fail to open.
//
// Works on WOW64 (32-bit) targets from the 64-bit agent: VirtualQueryEx
// and GetMappedFileNameW take addresses, not module lists.
package agent

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const memdumpSupported = true

// GetMappedFileNameW is not wrapped by x/sys/windows (v0.49.0).
var procGetMappedFileNameW = windows.NewLazySystemDLL("psapi.dll").NewProc("GetMappedFileNameW")

const (
	readChunk  = 1 << 20
	maxRegions = 1 << 20 // bound on the VirtualQueryEx walk; a process has ~10^3-10^4
)

func systemRoot() string {
	if v := os.Getenv("SystemRoot"); v != "" {
		return v
	}
	return `C:\Windows`
}

// memdumpSystemDirs are the image locations that make a new process "the
// OS's" unless it is in the sample tree (chooseTargets).
func memdumpSystemDirs() []string {
	dirs := []string{systemRoot()}
	for _, k := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if v := os.Getenv(k); v != "" {
			dirs = append(dirs, v)
		}
	}
	return dirs
}

// memdumpDir is beside the agent (%ProgramFiles%\Cherry), outside every
// watched file root.
func memdumpDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exe), "memdumps"), nil
}

func osDumpMemory(pid uint32, image string, w io.Writer, max int64) (int, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)

	var regions []memRegion
	files := map[uintptr]string{} // AllocationBase -> module path: one lookup per module, not per section
	var addr uintptr
	for range maxRegions {
		var mbi windows.MemoryBasicInformation
		if windows.VirtualQueryEx(h, addr, &mbi, unsafe.Sizeof(mbi)) != nil {
			break // past the top of user space (ERROR_INVALID_PARAMETER), or the process exited
		}
		m := memRegion{Base: uint64(mbi.BaseAddress), Size: uint64(mbi.RegionSize),
			State: mbi.State, Protect: mbi.Protect, Type: mbi.Type}
		if m.Type == memImage && m.State == memCommit {
			f, ok := files[mbi.AllocationBase]
			if !ok {
				f = mappedFile(h, mbi.AllocationBase)
				files[mbi.AllocationBase] = f
			}
			m.File = f
		}
		regions = append(regions, m)
		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			break // wrapped around the top of the address space
		}
		addr = next
	}
	if len(regions) == 0 {
		return 0, errors.New("no memory regions readable")
	}

	buf := make([]byte, readChunk)
	n := 0
	for _, m := range planRegions(regions, systemRoot(), image, max) {
		wrote := false
		for off := uint64(0); off < m.Size; off += readChunk {
			size := min(uint64(readChunk), m.Size-off)
			var got uintptr
			// A partial read (ERROR_PARTIAL_COPY: a page decommitted since
			// the walk) still returns what was read; skip the rest.
			_ = windows.ReadProcessMemory(h, uintptr(m.Base+off), &buf[0], uintptr(size), &got)
			_ = err
			if got > 0 {
				if _, werr := w.Write(buf[:got]); werr != nil {
					return n, werr
				}
				wrote = true
			}
		}
		if wrote {
			n++
		}
	}
	return n, nil
}

// mappedFile is the DOS path of the image mapped at base, "" if unknown.
// GetMappedFileNameW answers with an NT device path
// (\Device\HarddiskVolume3\Windows\System32\ntdll.dll). "" (unknown, so
// never treated as a %SystemRoot% module: dumped) when no drive maps it.
func mappedFile(h windows.Handle, base uintptr) string {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	r, _, _ := procGetMappedFileNameW.Call(uintptr(h), base, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if r == 0 || r > uintptr(len(buf)) {
		return ""
	}
	return dosPath(windows.UTF16ToString(buf[:r]), devs())
}

// devs is the drive map, read once: drives do not come and go in a guest.
var devs = sync.OnceValue(dosDevices)
