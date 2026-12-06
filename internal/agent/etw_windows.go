//go:build windows && (amd64 || arm64)

// etw_windows.go: process starts and file writes from the Windows kernel
// trace (#37), the counterpart of execwatch_linux.go and filewatch_linux.go.
//
// One session, the "NT Kernel Logger" (SystemTraceProvider), with the
// PROCESS and FILE_IO_INIT flags: its Process Start event carries the
// command line, which matters because ETW delivers events in buffers
// (about a second late) and a short-lived process is gone by then, so it
// cannot be read from the process itself. Event fields are read by name
// through TDH (tdh.dll), not by offset: their layout changes between event
// versions and Windows builds.
//
// Needs an elevated agent (SeSystemProfilePrivilege); without it, or with
// another tool holding the NT Kernel Logger, start fails and the agent
// polls only. There is one NT Kernel Logger per machine: a running one is
// stopped and replaced (a sandbox guest has nothing else that needs it).
//
// Layouts: evntrace.h / evntcons.h; sizes are checked at compile time
// against the 64-bit SDK values (hence the amd64/arm64 build tag; a 32-bit
// agent polls only, etw_windows_other.go).
package agent

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modAdvapi32         = windows.NewLazySystemDLL("advapi32.dll")
	modTdh              = windows.NewLazySystemDLL("tdh.dll")
	procStartTraceW     = modAdvapi32.NewProc("StartTraceW")
	procControlTraceW   = modAdvapi32.NewProc("ControlTraceW")
	procOpenTraceW      = modAdvapi32.NewProc("OpenTraceW")
	procProcessTrace    = modAdvapi32.NewProc("ProcessTrace")
	procCloseTrace      = modAdvapi32.NewProc("CloseTrace")
	procTdhGetPropSize  = modTdh.NewProc("TdhGetPropertySize")
	procTdhGetProperty  = modTdh.NewProc("TdhGetProperty")
	kernelLoggerName, _ = windows.UTF16FromString("NT Kernel Logger") // KERNEL_LOGGER_NAMEW
)

const (
	wnodeFlagTracedGUID         = 0x00020000
	eventTraceRealTimeMode      = 0x00000100
	eventTraceControlStop       = 1
	eventTraceFlagProcess       = 0x00000001
	eventTraceFlagFileIOInit    = 0x04000000
	processTraceModeRealTime    = 0x00000100
	processTraceModeEventRecord = 0x10000000
	errAlreadyExists            = 183

	// Opcodes (MOF classes Process_TypeGroup1, FileIo_Create/SimpleOp/ReadWrite).
	opProcessStart = 1
	opFileCreate   = 64
	opFileCleanup  = 65
	opFileClose    = 66
	opFileWrite    = 68
)

var (
	systemTraceControlGUID = windows.GUID{Data1: 0x9e814aad, Data2: 0x3204, Data3: 0x11d2, Data4: [8]byte{0x9a, 0x82, 0x00, 0x60, 0x08, 0xa8, 0x69, 0x39}}
	processEventGUID       = windows.GUID{Data1: 0x3d6fa8d0, Data2: 0xfe05, Data3: 0x11d0, Data4: [8]byte{0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}}
	fileIOEventGUID        = windows.GUID{Data1: 0x90cbdc39, Data2: 0x4a3e, Data3: 0x11d1, Data4: [8]byte{0x84, 0xf4, 0x00, 0x00, 0xf8, 0x04, 0x64, 0xe3}}
)

type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct { // EVENT_TRACE_PROPERTIES, 120 bytes
	Wnode                                                                                 wnodeHeader
	BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize, LogFileMode, FlushTimer  uint32
	EnableFlags                                                                           uint32
	AgeLimit                                                                              int32
	NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten, LogBuffersLost, RTBuffsLost uint32
	LoggerThreadID                                                                        uintptr
	LogFileNameOffset, LoggerNameOffset                                                   uint32
}

type eventHeader struct { // EVENT_HEADER, 80 bytes
	Size, HeaderType, Flags, EventProperty uint16
	ThreadID, ProcessID                    uint32
	TimeStamp                              int64
	ProviderID                             windows.GUID
	ID                                     uint16
	Version, Channel, Level, Opcode        uint8
	Task                                   uint16
	Keyword                                uint64
	ProcessorTime                          uint64
	ActivityID                             windows.GUID
}

type eventRecord struct { // EVENT_RECORD, 112 bytes
	Header                            eventHeader
	BufferContext                     uint32
	ExtendedDataCount, UserDataLength uint16
	ExtendedData, UserData, UserCtx   uintptr
}

type eventTrace struct { // EVENT_TRACE, 88 bytes
	Header                       [48]byte
	InstanceID, ParentInstanceID uint32
	ParentGUID                   windows.GUID
	MofData                      uintptr
	MofLength, ClientContext     uint32
}

type traceLogfileHeader struct { // TRACE_LOGFILE_HEADER, 280 bytes
	BufferSize, Version, ProviderVersion, NumberOfProcessors      uint32
	EndTime                                                       int64
	TimerResolution, MaximumFileSize, LogFileMode, BuffersWritten uint32
	LogInstanceGUID                                               windows.GUID
	LoggerName, LogFileName                                       uintptr
	TimeZone                                                      [172]byte // TIME_ZONE_INFORMATION
	BootTime, PerfFreq, StartTime                                 int64
	ReservedFlags, BuffersLost                                    uint32
}

type eventTraceLogfile struct { // EVENT_TRACE_LOGFILEW, 448 bytes
	LogFileName, LoggerName       uintptr
	CurrentTime                   int64
	BuffersRead, ProcessTraceMode uint32
	CurrentEvent                  eventTrace
	LogfileHeader                 traceLogfileHeader
	BufferCallback                uintptr
	BufferSize, Filled, EventsLst uint32
	EventRecordCallback           uintptr
	IsKernelTrace                 uint32
	Context                       uintptr
}

type propertyDataDescriptor struct { // PROPERTY_DATA_DESCRIPTOR
	PropertyName uint64 // LPCWSTR
	ArrayIndex   uint32
	Reserved     uint32
}

// Compile-time size checks: a mistaken field shifts everything after it.
var (
	_ [unsafe.Sizeof(eventTraceProperties{}) - 120]byte
	_ [120 - unsafe.Sizeof(eventTraceProperties{})]byte
	_ [unsafe.Sizeof(eventRecord{}) - 112]byte
	_ [112 - unsafe.Sizeof(eventRecord{})]byte
	_ [unsafe.Sizeof(traceLogfileHeader{}) - 280]byte
	_ [280 - unsafe.Sizeof(traceLogfileHeader{})]byte
	_ [unsafe.Sizeof(eventTraceLogfile{}) - 448]byte
	_ [448 - unsafe.Sizeof(eventTraceLogfile{})]byte
)

// === session control ===

// kernelProps returns EVENT_TRACE_PROPERTIES with the logger name after
// it, in a buffer aligned for the struct.
func kernelProps(flags uint32) *eventTraceProperties {
	size := unsafe.Sizeof(eventTraceProperties{}) + uintptr(len(kernelLoggerName)*2)
	buf := make([]uint64, (size+7)/8)
	p := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	p.Wnode.BufferSize = uint32(size)
	p.Wnode.Flags = wnodeFlagTracedGUID
	p.Wnode.GUID = systemTraceControlGUID
	p.Wnode.ClientContext = 1 // QPC timestamps
	p.LogFileMode = eventTraceRealTimeMode
	p.EnableFlags = flags
	p.BufferSize = 64 // KiB; with the buffer counts below, room for a burst
	p.MinimumBuffers, p.MaximumBuffers = 32, 256
	p.FlushTimer = 1 // seconds: the delivery latency
	p.LoggerNameOffset = uint32(unsafe.Sizeof(eventTraceProperties{}))
	return p
}

func stopKernelLogger() {
	p := kernelProps(0)
	procControlTraceW.Call(0, uintptr(unsafe.Pointer(&kernelLoggerName[0])), uintptr(unsafe.Pointer(p)), eventTraceControlStop)
}

func startKernelLogger(flags uint32) error {
	for try := 0; ; try++ {
		var h uint64
		p := kernelProps(flags)
		r, _, _ := procStartTraceW.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&kernelLoggerName[0])), uintptr(unsafe.Pointer(p)))
		if r == errAlreadyExists && try == 0 {
			stopKernelLogger() // a leftover (a crashed agent) or another tool's
			continue
		}
		if r != 0 {
			return fmt.Errorf("StartTrace(NT Kernel Logger): %w", syscall.Errno(r))
		}
		return nil
	}
}

// === TDH property access ===

func utf16Name(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

var (
	propProcessID   = utf16Name("ProcessId")
	propParentID    = utf16Name("ParentId")
	propImageFile   = utf16Name("ImageFileName")
	propCommandLine = utf16Name("CommandLine")
	propFileObject  = utf16Name("FileObject")
	propOpenPath    = utf16Name("OpenPath")
)

// tdhProp returns the raw bytes of one top-level property, nil if absent.
func tdhProp(r *eventRecord, name *uint16) []byte {
	d := propertyDataDescriptor{PropertyName: uint64(uintptr(unsafe.Pointer(name))), ArrayIndex: 0xFFFFFFFF}
	var size uint32
	ret, _, _ := procTdhGetPropSize.Call(uintptr(unsafe.Pointer(r)), 0, 0, 1, uintptr(unsafe.Pointer(&d)), uintptr(unsafe.Pointer(&size)))
	if ret != 0 || size == 0 || size > 1<<16 {
		return nil
	}
	b := make([]byte, size)
	ret, _, _ = procTdhGetProperty.Call(uintptr(unsafe.Pointer(r)), 0, 0, 1, uintptr(unsafe.Pointer(&d)), uintptr(size), uintptr(unsafe.Pointer(&b[0])))
	runtime.KeepAlive(name)
	if ret != 0 {
		return nil
	}
	return b
}

func tdhUint(r *eventRecord, name *uint16) uint64 {
	switch b := tdhProp(r, name); len(b) {
	case 4:
		return uint64(binary.LittleEndian.Uint32(b))
	case 8:
		return binary.LittleEndian.Uint64(b)
	}
	return 0
}

func tdhUTF16(r *eventRecord, name *uint16) string {
	b := tdhProp(r, name)
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return windows.UTF16ToString(u)
}

func tdhANSI(r *eventRecord, name *uint16) string {
	b := tdhProp(r, name)
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// === the shared trace ===

// kernelTrace is the one NT Kernel Logger session, shared by the exec and
// file watchers (the agent starts both per analysis session): started by
// the first Watch, stopped when the last one's ctx ends.
type kernelTrace struct {
	mu     sync.Mutex
	subs   int
	onProc func(p, parent Proc)
	onFile func(path string)
	stop   func()
	files  fileTracker       // callback thread only
	devs   map[string]string // \Device\HarddiskVolumeN -> C:
	self   uint32
}

var theKernelTrace = &kernelTrace{}

// etwHandler is what the one process-wide callback calls: NewCallback
// slots are never freed, so the callback is created once and dispatches.
var (
	etwHandler  atomic.Pointer[kernelTrace]
	etwCallback = syscall.NewCallback(func(r *eventRecord) uintptr {
		if k := etwHandler.Load(); k != nil {
			k.event(r)
		}
		return 0
	})
)

func (k *kernelTrace) watch(ctx context.Context, onProc func(p, parent Proc), onFile func(string)) error {
	k.mu.Lock()
	if k.subs == 0 {
		if err := k.start(); err != nil {
			k.mu.Unlock()
			return err
		}
	}
	k.subs++
	if onProc != nil {
		k.onProc = onProc
	}
	if onFile != nil {
		k.onFile = onFile
	}
	k.mu.Unlock()
	<-ctx.Done()
	k.mu.Lock()
	if onProc != nil {
		k.onProc = nil
	}
	if onFile != nil {
		k.onFile = nil
	}
	k.subs--
	var stop func()
	if k.subs == 0 {
		stop, k.stop = k.stop, nil
	}
	k.mu.Unlock()
	if stop != nil {
		stop() // outside mu: the callback thread may be waiting for it
	}
	return nil
}

func (k *kernelTrace) start() error {
	k.devs = dosDevices()
	k.self = uint32(os.Getpid())
	k.files = fileTracker{}
	if err := startKernelLogger(eventTraceFlagProcess | eventTraceFlagFileIOInit); err != nil {
		return err
	}
	lf := &eventTraceLogfile{
		LoggerName:          uintptr(unsafe.Pointer(&kernelLoggerName[0])),
		ProcessTraceMode:    processTraceModeRealTime | processTraceModeEventRecord,
		EventRecordCallback: etwCallback,
	}
	th, _, err := procOpenTraceW.Call(uintptr(unsafe.Pointer(lf)))
	if th == ^uintptr(0) { // INVALID_PROCESSTRACE_HANDLE
		stopKernelLogger()
		return fmt.Errorf("OpenTrace: %w", err)
	}
	etwHandler.Store(k)
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread() // ProcessTrace calls back on this thread
		h := uint64(th)
		procProcessTrace.Call(uintptr(unsafe.Pointer(&h)), 1, 0, 0)
		runtime.KeepAlive(lf)
		close(done)
	}()
	k.stop = func() {
		stopKernelLogger()
		procCloseTrace.Call(th)
		<-done
		etwHandler.CompareAndSwap(k, nil)
	}
	return nil
}

func (k *kernelTrace) event(r *eventRecord) {
	h := &r.Header
	switch {
	case h.ProviderID == processEventGUID && h.Opcode == opProcessStart:
		k.mu.Lock()
		fn := k.onProc
		k.mu.Unlock()
		if fn == nil {
			return
		}
		p := Proc{
			PID: uint32(tdhUint(r, propProcessID)), PPID: uint32(tdhUint(r, propParentID)),
			Name: tdhANSI(r, propImageFile), Cmdline: tdhUTF16(r, propCommandLine),
		}
		if p.PID <= 4 {
			return
		}
		if path, cmd := pathAndCmdline(p.PID); path != "" { // still running: the full path and name, as the poller has them
			p.Path, p.Name = path, filepath.Base(path)
			if cmd != "" {
				p.Cmdline = cmd
			}
		}
		parent := Proc{PID: p.PPID}
		if path, _ := pathAndCmdline(p.PPID); path != "" {
			parent.Name = filepath.Base(path)
		}
		fn(p, parent)
	case h.ProviderID == fileIOEventGUID:
		switch h.Opcode {
		case opFileCreate:
			if h.ProcessID == k.self {
				return // the agent's own files (the extracted sample, uploads)
			}
			if p := dosPath(tdhUTF16(r, propOpenPath), k.devs); p != "" {
				k.files.create(tdhUint(r, propFileObject), p)
			}
		case opFileWrite:
			k.files.write(tdhUint(r, propFileObject))
		case opFileCleanup, opFileClose:
			if p, ok := k.files.closed(tdhUint(r, propFileObject)); ok {
				k.mu.Lock()
				fn := k.onFile
				k.mu.Unlock()
				if fn != nil {
					fn(p)
				}
			}
		}
	}
}

// dosDevices maps each drive's NT device name to the drive (C: etc.).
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

// etwExecs and etwFiles are the agent's ExecSource and FileWatch on Windows.
type etwExecs struct{}
type etwFiles struct{}

func (etwExecs) Watch(ctx context.Context, fn func(p, parent Proc)) error {
	return theKernelTrace.watch(ctx, fn, nil)
}

func (etwFiles) Watch(ctx context.Context, _ []FileRoot, fn func(string)) error {
	return theKernelTrace.watch(ctx, nil, fn)
}

func kernelSources() (ExecSource, FileWatch) { return etwExecs{}, etwFiles{} }
