// Package etw reads Windows' own event streams (Event Tracing for Windows) to
// count network bytes per program and to see which program looked up which
// name. It needs administrator rights, so only the helper service runs it.
//
// Only byte counts and looked-up names are kept: nothing about the content of
// the traffic is seen.
package etw

import (
	"net"
	"sync"
	"sync/atomic"
	"unsafe"
)

const (
	sessionName = "NetworkWarden-NetUsage"
	keywordIPv4 = 0x10
	keywordIPv6 = 0x20
)

var active atomic.Pointer[Session]

// Key identifies a flow bucket: a process and the remote address.
type Key struct {
	PID uint32
	IP  [16]byte // IPv4 as ::ffff:a.b.c.d
}

// Bytes are the counts for one bucket.
type Bytes struct{ In, Out uint64 }

// Session is a running capture.
type Session struct {
	t        *trace
	mu       sync.Mutex
	counts   map[Key]*Bytes
	maxKeys  int
	overflow map[uint32]*Bytes // per process once the table is full
	local    atomic.Pointer[map[[16]byte]bool]
	events   atomic.Uint64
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
	s := &Session{counts: map[Key]*Bytes{}, overflow: map[uint32]*Bytes{}, maxKeys: maxKeys}
	if s.maxKeys <= 0 {
		s.maxKeys = 50000
	}
	if !active.CompareAndSwap(nil, s) {
		return nil, errAlreadyRunning
	}
	t, err := startTrace(sessionName, kernelNetworkGUID, 4, keywordIPv4|keywordIPv6)
	if err != nil {
		active.CompareAndSwap(s, nil)
		return nil, err
	}
	s.t = t
	return s, nil
}

// Stop ends the capture and waits for the reader to finish.
func (s *Session) Stop() {
	s.t.stop()
	active.CompareAndSwap(s, nil)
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
	_              [12]byte
	ProcessID      uint32 // EventHeader.ProcessId
	_              [8]byte
	Provider       guid   // EventHeader.ProviderId
	ID             uint16 // EventHeader.EventDescriptor.Id
	Version        uint8  // EventHeader.EventDescriptor.Version
	_              [43]byte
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

func onNetEvent(rec *eventRecord) {
	s := active.Load()
	if s == nil {
		return
	}
	kind, ok := eventKinds[rec.ID]
	if !ok || rec.UserData == 0 {
		return
	}
	data := unsafe.Slice((*byte)(unsafe.Pointer(rec.UserData)), rec.UserDataLength)
	pid, size, remote, ok := parsePayload(data, kind.v6, s.local.Load())
	if !ok {
		return
	}
	s.add(Key{PID: pid, IP: remote}, size, kind.recv)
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
