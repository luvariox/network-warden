package etw

import (
	"sync/atomic"
	"unicode/utf16"
	"unsafe"
)

// DNSWatch reports which program looked up which name, using the
// Microsoft-Windows-DNS-Client events (written in the program that asks).
type DNSWatch struct {
	t  *trace
	fn func(pid uint32, name string)
}

var dnsActive atomic.Pointer[DNSWatch]

// Query-completed event of Microsoft-Windows-DNS-Client. Its first field is
// the name that was looked up.
const dnsQueryCompleted = 3008

// WatchDNS calls fn for every name looked up on this PC (from many threads).
func WatchDNS(fn func(pid uint32, name string)) (*DNSWatch, error) {
	w := &DNSWatch{fn: fn}
	if !dnsActive.CompareAndSwap(nil, w) {
		return nil, errAlreadyRunning
	}
	t, err := startTrace("NetworkWarden-DNS", dnsClientGUID, 5, 0)
	if err != nil {
		dnsActive.CompareAndSwap(w, nil)
		return nil, err
	}
	w.t = t
	return w, nil
}

// Stop ends watching.
func (w *DNSWatch) Stop() {
	w.t.stop()
	dnsActive.CompareAndSwap(w, nil)
}

func onDNSEvent(rec *eventRecord) {
	w := dnsActive.Load()
	if w == nil || rec.ID != dnsQueryCompleted || rec.UserData == 0 {
		return
	}
	data := unsafe.Slice((*byte)(unsafe.Pointer(rec.UserData)), rec.UserDataLength)
	if name := utf16z(data, 256); name != "" {
		w.fn(rec.ProcessID, name)
	}
}

// utf16z reads a null-terminated UTF-16 string from the start of b.
func utf16z(b []byte, max int) string {
	var u []uint16
	for i := 0; i+1 < len(b) && len(u) < max; i += 2 {
		c := uint16(b[i]) | uint16(b[i+1])<<8
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}
