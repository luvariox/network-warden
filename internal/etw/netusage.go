// Package etw counts network bytes per process and remote address using the
// Windows "Microsoft-Windows-Kernel-Network" event provider (Event Tracing for
// Windows). It needs administrator rights, so only the helper service runs it.
//
// Only byte counts are kept: process id, remote address, bytes in and out.
// Nothing about the content of the traffic is seen.
package etw

import (
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi             = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW    = advapi.NewProc("StartTraceW")
	procControlTraceW  = advapi.NewProc("ControlTraceW")
	procEnableTraceEx2 = advapi.NewProc("EnableTraceEx2")
	procOpenTraceW     = advapi.NewProc("OpenTraceW")
	procProcessTrace   = advapi.NewProc("ProcessTrace")
	procCloseTrace     = advapi.NewProc("CloseTrace")
	kernelNetworkGUID  = windows.GUID{Data1: 0x7DD42A49, Data2: 0x5329, Data3: 0x4832, Data4: [8]byte{0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88}}
	invalidTraceHandle = ^uint64(0)
	errAlreadyRunning  = errors.New("already running")
	callbackOnce       sync.Once
	callbackPtr        uintptr
	active             atomic.Pointer[Session]
)

const (
	sessionName = "NetworkWarden-NetUsage"

	wnodeFlagTracedGUID     = 0x00020000
	eventTraceRealTimeMode  = 0x00000100
	eventTraceControlStop   = 1
	enableProvider          = 1
	processTraceRealTime    = 0x00000100
	processTraceEventRecord = 0x10000000
	errAlreadyExists        = 183 // ERROR_ALREADY_EXISTS

	keywordIPv4 = 0x10
	keywordIPv6 = 0x20

	propsSize   = 120 // EVENT_TRACE_PROPERTIES
	logfileSize = 448 // EVENT_TRACE_LOGFILEW on 64-bit Windows
)

// Key identifies a flow bucket: a process and the remote address.
type Key struct {
	PID uint32
	IP  [16]byte // IPv4 as ::ffff:a.b.c.d
}

// Bytes are the counts for one bucket.
type Bytes struct{ In, Out uint64 }

// Session is a running capture.
type Session struct {
	handle   uint64 // session (controller) handle
	trace    uint64 // consumer handle
	props    []byte
	mu       sync.Mutex
	counts   map[Key]*Bytes
	maxKeys  int
	overflow map[uint32]*Bytes // per process once the table is full
	local    atomic.Pointer[map[[16]byte]bool]
	events   atomic.Uint64
	done     chan struct{}
	stopOnce sync.Once
}

// SetLocalAddrs tells the session which addresses belong to this PC, so the
// other end of each flow is recorded as the remote address.
func (s *Session) SetLocalAddrs(ips []net.IP) {
	m := map[[16]byte]bool{}
	for _, ip := range ips {
		if v := ip.To16(); v != nil {
			var k [16]byte
			copy(k[:], v)
			m[k] = true
		}
	}
	s.local.Store(&m)
}

// Start begins counting. Any leftover session with the same name (from a
// crash) is stopped first.
func Start(maxKeys int) (*Session, error) {
	if active.Load() != nil {
		return nil, errAlreadyRunning
	}
	if err := procStartTraceW.Find(); err != nil {
		return nil, err
	}
	stopByName()
	s := &Session{counts: map[Key]*Bytes{}, overflow: map[uint32]*Bytes{}, maxKeys: maxKeys, done: make(chan struct{})}
	if s.maxKeys <= 0 {
		s.maxKeys = 50000
	}
	s.props = newProps()
	name, _ := windows.UTF16PtrFromString(sessionName)
	r, _, _ := procStartTraceW.Call(uintptr(unsafe.Pointer(&s.handle)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&s.props[0])))
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	r, _, _ = procEnableTraceEx2.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&kernelNetworkGUID)), enableProvider,
		4 /* information */, keywordIPv4|keywordIPv6, 0, 0, 0)
	if r != 0 {
		s.stopSession()
		return nil, syscall.Errno(r)
	}
	callbackOnce.Do(func() { callbackPtr = syscall.NewCallback(onEvent) })
	logfile := make([]byte, logfileSize)
	*(*uintptr)(unsafe.Pointer(&logfile[8])) = uintptr(unsafe.Pointer(name))                  // LoggerName
	*(*uint32)(unsafe.Pointer(&logfile[28])) = processTraceRealTime | processTraceEventRecord // ProcessTraceMode
	*(*uintptr)(unsafe.Pointer(&logfile[424])) = callbackPtr                                  // EventRecordCallback
	r, _, _ = procOpenTraceW.Call(uintptr(unsafe.Pointer(&logfile[0])))
	s.trace = uint64(r)
	if s.trace == invalidTraceHandle {
		s.stopSession()
		return nil, errors.New("OpenTrace failed")
	}
	active.Store(s)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		h := s.trace
		procProcessTrace.Call(uintptr(unsafe.Pointer(&h)), 1, 0, 0) // blocks until the session stops
		close(s.done)
	}()
	runtime.KeepAlive(name)
	return s, nil
}

func newProps() []byte {
	nameLen := (len(sessionName) + 1) * 2
	b := make([]byte, propsSize+nameLen)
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
	*(*windows.GUID)(unsafe.Pointer(&b[24])) = g // Wnode.Guid
	return b
}

func stopByName() {
	props := newProps()
	name, _ := windows.UTF16PtrFromString(sessionName)
	procControlTraceW.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&props[0])), eventTraceControlStop)
}

func (s *Session) stopSession() {
	procControlTraceW.Call(uintptr(s.handle), 0, uintptr(unsafe.Pointer(&s.props[0])), eventTraceControlStop)
}

// Stop ends the capture and waits for the reader to finish.
func (s *Session) Stop() {
	s.stopOnce.Do(func() {
		s.stopSession()
		if s.trace != 0 && s.trace != invalidTraceHandle {
			procCloseTrace.Call(uintptr(s.trace))
		}
		<-s.done
		active.CompareAndSwap(s, nil)
	})
}

// PIDs lists the processes seen since the last Drain.
func (s *Session) PIDs() []uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[uint32]bool{}
	for k := range s.counts {
		seen[k.PID] = true
	}
	for pid := range s.overflow {
		seen[pid] = true
	}
	out := make([]uint32, 0, len(seen))
	for pid := range seen {
		out = append(out, pid)
	}
	return out
}

// Drain returns the counts since the last call and resets them. Flows of
// processes that didn't fit in the table come back with a zero IP.
func (s *Session) Drain() (map[Key]Bytes, uint64) {
	s.mu.Lock()
	out := make(map[Key]Bytes, len(s.counts)+len(s.overflow))
	for k, v := range s.counts {
		out[k] = *v
	}
	for pid, v := range s.overflow {
		k := Key{PID: pid}
		b := out[k]
		b.In += v.In
		b.Out += v.Out
		out[k] = b
	}
	s.counts = map[Key]*Bytes{}
	s.overflow = map[uint32]*Bytes{}
	s.mu.Unlock()
	return out, s.events.Swap(0)
}

// eventRecord mirrors the parts of EVENT_RECORD that are read.
type eventRecord struct {
	_              [40]byte
	ID             uint16 // EventHeader.EventDescriptor.Id
	_              [44]byte
	UserDataLength uint16
	_              [8]byte
	UserData       uintptr
}

// Event ids of Microsoft-Windows-Kernel-Network: data sent/received over
// TCP and UDP, for IPv4 and IPv6.
var eventKinds = map[uint16]struct {
	v6, recv bool
}{
	10: {false, false}, 11: {false, true}, // TCP IPv4 send / receive
	26: {true, false}, 27: {true, true}, // TCP IPv6
	42: {false, false}, 43: {false, true}, // UDP IPv4
	58: {true, false}, 59: {true, true}, // UDP IPv6
}

func onEvent(rec *eventRecord) uintptr {
	s := active.Load()
	if s == nil || rec == nil {
		return 0
	}
	kind, ok := eventKinds[rec.ID]
	if !ok || rec.UserData == 0 {
		return 0
	}
	data := unsafe.Slice((*byte)(unsafe.Pointer(rec.UserData)), rec.UserDataLength)
	pid, size, remote, ok := parsePayload(data, kind.v6, s.local.Load())
	if !ok {
		return 0
	}
	s.add(Key{PID: pid, IP: remote}, size, kind.recv)
	return 0
}

// parsePayload reads PID, size and the two addresses (all event layouts start
// the same way: PID, size, daddr, saddr). The remote end is whichever address
// isn't this PC's.
func parsePayload(b []byte, v6 bool, local *map[[16]byte]bool) (pid uint32, size uint32, remote [16]byte, ok bool) {
	alen := 4
	if v6 {
		alen = 16
	}
	if len(b) < 8+2*alen {
		return 0, 0, remote, false
	}
	pid = le32(b[0:])
	size = le32(b[4:])
	da, sa := addr(b[8:8+alen]), addr(b[8+alen:8+2*alen])
	remote = da
	if local != nil && (*local)[da] && !(*local)[sa] {
		remote = sa
	}
	return pid, size, remote, true
}

func addr(b []byte) [16]byte {
	var k [16]byte
	if len(b) == 4 {
		copy(k[:], net.IPv4(b[0], b[1], b[2], b[3]).To16())
	} else {
		copy(k[:], b)
	}
	return k
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func (s *Session) add(k Key, size uint32, recv bool) {
	s.events.Add(1)
	s.mu.Lock()
	c := s.counts[k]
	if c == nil {
		if len(s.counts) >= s.maxKeys {
			c = s.overflow[k.PID]
			if c == nil {
				c = &Bytes{}
				s.overflow[k.PID] = c
			}
		} else {
			c = &Bytes{}
			s.counts[k] = c
		}
	}
	if recv {
		c.In += uint64(size)
	} else {
		c.Out += uint64(size)
	}
	s.mu.Unlock()
}
