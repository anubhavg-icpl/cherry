//go:build windows

// sys_windows.go: live process and TCP observers. Processes use Toolhelp32 +
// NtQueryInformationProcess through x/sys/windows (no WMI: polling WMI every
// 2 s is itself visible noise in the process feed); TCP uses gopsutil.
//
// Failures on individual processes (protected, exited mid-scan) yield empty
// Path/Cmdline, never an error: a partial table beats no table.
package agent

import (
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Compile-time guard: NtQueryInformationProcess class 60 is ProcessCommandLineInformation
// (Win 8.1+). x/sys exposes it only as an iota-enum member; if that enum ever
// shifts this stops the build instead of querying the wrong class.
const _ = uint(windows.ProcessCommandLineInformation-60) + uint(60-windows.ProcessCommandLineInformation)

type winSources struct{}

// SystemSources returns the live observers for this OS.
func SystemSources() Sources {
	execs, files := kernelSources() // ETW (#37); nil on a 32-bit agent
	return Sources{Procs: winSources{}, Net: winSources{}, Reg: regSource{}, TreeRoot: windowsTreeRoot,
		Execs: execs, FileWrites: files}
}

// DefaultHome is the installing user's profile (the installer runs elevated
// but as that user, so this is the analyst's profile, not SYSTEM's).
func DefaultHome() string { h, _ := os.UserHomeDir(); return h }

// === processes ===

func (winSources) Processes() ([]Proc, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	var out []Proc
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		p := Proc{PID: e.ProcessID, PPID: e.ParentProcessID, Name: windows.UTF16ToString(e.ExeFile[:])}
		if p.PID > 4 { // 0 = Idle, 4 = System: not openable
			p.Path, p.Cmdline = pathAndCmdline(p.PID)
		}
		out = append(out, p)
	}
	if err != windows.ERROR_NO_MORE_FILES {
		return out, err
	}
	return out, nil
}

func pathAndCmdline(pid uint32) (path, cmd string) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
		path = windows.UTF16ToString(buf[:n])
	}
	return path, cmdLine(h)
}

// cmdLine: first call sizes the buffer (it fails by design with a length
// status), second fills a UNICODE_STRING whose text lives in the same buffer.
func cmdLine(h windows.Handle) string {
	var need uint32
	windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, nil, 0, &need)
	if need < uint32(unsafe.Sizeof(windows.NTUnicodeString{})) || need > 1<<20 {
		return ""
	}
	buf := make([]byte, need)
	if windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), need, &need) != nil {
		return ""
	}
	return (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0])).String()
}

// === TCP table ===

// TCP connections come from gopsutil (conns.go), which wraps iphlpapi's
// GetExtendedTcpTable (v4 + v6, owner PID) and is maintained against real
// Windows releases; hand-decoding MIB_TCP*TABLE_OWNER_PID rows was the most
// fragile code in the agent.

func (winSources) Conns() ([]Conn, error) { return gopsutilNet{}.Conns() }

// FileRoots are the folders watched for file activity (files.go): where
// samples drop payloads and persistence, in the analyst's profile and
// system-wide. Browser and Windows caches are skipped: they churn on every
// page view and would bury the sample's own files.
func FileRoots(home string) []FileRoot {
	skip := []string{"Cache", "Code Cache", "GPUCache", "INetCache", "WebCache", "Packages", "CacheStorage", "Service Worker"}
	env := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	sys := env("SystemRoot", `C:\Windows`)
	return []FileRoot{
		{Dir: filepath.Join(home, "Desktop"), Depth: 3},
		{Dir: filepath.Join(home, "Downloads"), Depth: 2},
		{Dir: filepath.Join(home, "Documents"), Depth: 2},
		{Dir: filepath.Join(home, "AppData", "Roaming"), Depth: 4, Skip: skip}, // includes the Startup folder
		{Dir: filepath.Join(home, "AppData", "Local", "Temp"), Depth: 3},
		{Dir: env("ProgramData", `C:\ProgramData`), Depth: 2, Skip: append(skip, "Microsoft")},
		{Dir: env("PUBLIC", `C:\Users\Public`), Depth: 3},
		{Dir: filepath.Join(sys, "Temp"), Depth: 2},
		{Dir: filepath.Join(sys, "Tasks"), Depth: 2},
	}
}

// dosDevices maps each drive's NT device name to the drive (C: etc.), for
// dosPath (etw.go). Here rather than in etw_windows.go because the memory
// dumper (memdump_windows.go) needs it on every architecture.
func dosDevices() map[string]string {
	out := map[string]string{}
	buf := make([]uint16, windows.MAX_PATH)
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		d, _ := windows.UTF16PtrFromString(drive)
		if n, err := windows.QueryDosDevice(d, &buf[0], uint32(len(buf))); err == nil && n > 0 {
			out[windows.UTF16ToString(buf)] = drive
		}
	}
	return out
}
