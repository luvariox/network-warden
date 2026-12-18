package etw

import (
	"errors"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type guid = windows.GUID

var (
	advapi             = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW    = advapi.NewProc("StartTraceW")
	procControlTraceW  = advapi.NewProc("ControlTraceW")
	procEnableTraceEx2 = advapi.NewProc("EnableTraceEx2")
	procOpenTraceW     = advapi.NewProc("OpenTraceW")
	procProcessTrace   = advapi.NewProc("ProcessTrace")
	procCloseTrace     = advapi.NewProc("CloseTrace")
	invalidTraceHandle = ^uint64(0)
	errAlreadyRunning  = errors.New("already running")
	callbackOnce       sync.Once
	callbackPtr        uintptr

	// Microsoft-Windows-Kernel-Network
	kernelNetworkGUID = guid{Data1: 0x7DD42A49, Data2: 0x5329, Data3: 0x4832, Data4: [8]byte{0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88}}
	// Microsoft-Windows-Kernel-Process
	kernelProcessGUID = guid{Data1: 0x22FB2CD6, Data2: 0x0E7B, Data3: 0x422B, Data4: [8]byte{0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}}
	// Microsoft-Windows-DNS-Client
	dnsClientGUID = guid{Data1: 0x1C95126E, Data2: 0x7EEA, Data3: 0x49A9, Data4: [8]byte{0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D}}
)

const (
	wnodeFlagTracedGUID     = 0x00020000
	eventTraceRealTimeMode  = 0x00000100
	eventTraceControlStop   = 1
	enableProvider          = 1
	processTraceRealTime    = 0x00000100
	processTraceEventRecord = 0x10000000

	propsSize   = 120 // EVENT_TRACE_PROPERTIES
	logfileSize = 448 // EVENT_TRACE_LOGFILEW on 64-bit Windows
)

// trace is one real-time ETW session with one provider and a reader thread.
type trace struct {
	handle uint64 // session (controller) handle
	trace  uint64 // consumer handle
	props  []byte
	done   chan struct{}
	once   sync.Once
}

// startTrace starts a real-time session (stopping a leftover one with the
// same name first, e.g. after a crash), enables the provider and starts
// reading events on a thread of its own.
func startTrace(name string, provider guid, level uint8, keywords uint64) (*trace, error) {
	return startTraceWith(name, []enable{{provider, level, keywords}, {kernelProcessGUID, 4, keywordProcess}})
}

// enable is one provider to switch on in a session.
type enable struct {
	provider guid
	level    uint8
	keywords uint64
}

// startTraceWith starts a session with several providers. Every session also
// follows process starts, so programs are named even if they end quickly.
func startTraceWith(name string, providers []enable) (*trace, error) {
	if err := procStartTraceW.Find(); err != nil {
		return nil, err
	}
	stopByName(name)
	t := &trace{props: newProps(name), done: make(chan struct{})}
	n, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procStartTraceW.Call(uintptr(unsafe.Pointer(&t.handle)), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&t.props[0])))
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	for i, p := range providers {
		g := p.provider
		r, _, _ = procEnableTraceEx2.Call(uintptr(t.handle), uintptr(unsafe.Pointer(&g)), enableProvider,
			uintptr(p.level), uintptr(p.keywords), 0, 0, 0)
		if r != 0 && i == 0 { // the main provider is required; the process names are a bonus
			t.stopSession()
			return nil, syscall.Errno(r)
		}
	}
	callbackOnce.Do(func() { callbackPtr = syscall.NewCallback(onEvent) })
	logfile := make([]byte, logfileSize)
	*(*uintptr)(unsafe.Pointer(&logfile[8])) = uintptr(unsafe.Pointer(n))                     // LoggerName
	*(*uint32)(unsafe.Pointer(&logfile[28])) = processTraceRealTime | processTraceEventRecord // ProcessTraceMode
	*(*uintptr)(unsafe.Pointer(&logfile[424])) = callbackPtr                                  // EventRecordCallback
	r, _, _ = procOpenTraceW.Call(uintptr(unsafe.Pointer(&logfile[0])))
	runtime.KeepAlive(n)
	t.trace = uint64(r)
	if t.trace == invalidTraceHandle {
		t.stopSession()
		return nil, errors.New("OpenTrace failed")
	}
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		h := t.trace
		procProcessTrace.Call(uintptr(unsafe.Pointer(&h)), 1, 0, 0) // blocks until the session stops
		close(t.done)
	}()
	return t, nil
}

func newProps(name string) []byte {
	b := make([]byte, propsSize+(len(name)+1)*2)
	put32 := func(off int, v uint32) { *(*uint32)(unsafe.Pointer(&b[off])) = v }
	put32(0, uint32(len(b)))       // Wnode.BufferSize
	put32(40, 1)                   // Wnode.ClientContext: QueryPerformanceCounter
	put32(44, wnodeFlagTracedGUID) // Wnode.Flags
	put32(48, 64)                  // BufferSize (KB)
	put32(52, 8)                   // MinimumBuffers
	put32(56, 64)                  // MaximumBuffers
	put32(64, eventTraceRealTimeMode)
	put32(68, 1)          // FlushTimer (s)
	put32(116, propsSize) // LoggerNameOffset
	g, _ := windows.GenerateGUID()
	*(*guid)(unsafe.Pointer(&b[24])) = g // Wnode.Guid
	return b
}

func stopByName(name string) {
	props := newProps(name)
	n, _ := windows.UTF16PtrFromString(name)
	procControlTraceW.Call(0, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&props[0])), eventTraceControlStop)
}

func (t *trace) stopSession() {
	procControlTraceW.Call(uintptr(t.handle), 0, uintptr(unsafe.Pointer(&t.props[0])), eventTraceControlStop)
}

// stop ends the session and waits for the reader to finish.
func (t *trace) stop() {
	t.once.Do(func() {
		t.stopSession()
		if t.trace != 0 && t.trace != invalidTraceHandle {
			procCloseTrace.Call(uintptr(t.trace))
		}
		<-t.done
	})
}

// onEvent receives every event of every session and hands it on.
func onEvent(rec *eventRecord) uintptr {
	if rec == nil {
		return 0
	}
	switch rec.Provider {
	case kernelNetworkGUID:
		onNetEvent(rec)
	case dnsClientGUID:
		onDNSEvent(rec)
	case kernelProcessGUID:
		onProcessEvent(rec)
	}
	return 0
}
