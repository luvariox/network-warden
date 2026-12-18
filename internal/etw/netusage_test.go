package etw

import (
	"net"
	"os"
	"testing"
	"time"
	"unsafe"
)

func TestUTF16z(t *testing.T) {
	b := []byte{'a', 0, 'd', 0, 's', 0, '.', 0, 'x', 0, 0, 0, 'z', 0}
	if got := utf16z(b); got != "ads.x" {
		t.Fatal(got)
	}
	if utf16z(nil) != "" || utf16z([]byte{'a'}) != "" {
		t.Fatal("short input")
	}
}

func TestEventRecordLayout(t *testing.T) {
	var r eventRecord
	if o := unsafe.Offsetof(r.ProcessID); o != 12 {
		t.Errorf("process id at %d, want 12", o)
	}
	if o := unsafe.Offsetof(r.Provider); o != 24 {
		t.Errorf("provider at %d, want 24", o)
	}
	if o := unsafe.Offsetof(r.ID); o != 40 {
		t.Errorf("event id at %d, want 40", o)
	}
	if o := unsafe.Offsetof(r.UserDataLength); o != 86 {
		t.Errorf("UserDataLength at %d, want 86", o)
	}
	if o := unsafe.Offsetof(r.UserData); o != 96 {
		t.Errorf("UserData at %d, want 96", o)
	}
}

func TestParsePayload(t *testing.T) {
	// PID 1234, 1500 bytes, daddr 203.0.113.9, saddr 192.168.1.20
	b := []byte{0xD2, 0x04, 0, 0, 0xDC, 0x05, 0, 0, 203, 0, 113, 9, 192, 168, 1, 20, 0x01, 0xBB, 0xC0, 0x00}
	pid, size, remote, ok := parsePayload(b, false, nil)
	if !ok || pid != 1234 || size != 1500 || !net.IP(remote[:]).Equal(net.ParseIP("203.0.113.9")) {
		t.Fatal(pid, size, net.IP(remote[:]), ok)
	}
	// with the destination being this PC (a receive), the source is the remote end
	local := map[[16]byte]bool{}
	var k [16]byte
	copy(k[:], net.ParseIP("203.0.113.9").To16())
	local[k] = true
	_, _, remote, _ = parsePayload(b, false, &local)
	if !net.IP(remote[:]).Equal(net.ParseIP("192.168.1.20")) {
		t.Fatal("remote", net.IP(remote[:]))
	}
	if _, _, _, ok := parsePayload(b[:10], false, nil); ok {
		t.Fatal("short payload accepted")
	}
	v6 := make([]byte, 8+32)
	v6[0] = 7
	copy(v6[8:], net.ParseIP("2001:db8::1"))
	pid, _, remote, ok = parsePayload(v6, true, nil)
	if !ok || pid != 7 || !net.IP(remote[:]).Equal(net.ParseIP("2001:db8::1")) {
		t.Fatal("v6", pid, net.IP(remote[:]))
	}
}

func TestOverflowAndDrain(t *testing.T) {
	s := &Session{counts: map[Key]*Bytes{}, overflow: map[uint32]*Bytes{}, maxKeys: 2}
	for i := 0; i < 5; i++ {
		var ip [16]byte
		ip[15] = byte(i + 1)
		s.add(Key{PID: 9, IP: ip}, 100, i%2 == 0)
	}
	got, events := s.Drain()
	var in, out uint64
	for _, v := range got {
		in += v.In
		out += v.Out
	}
	if in != 300 || out != 200 || events != 5 || len(got) != 3 {
		t.Fatalf("in %d out %d events %d keys %d", in, out, events, len(got))
	}
	if again, _ := s.Drain(); len(again) != 0 {
		t.Fatal("not reset")
	}
}

// TestLiveCapture needs administrator rights:
//
//	NW_LIVE_ETW=1 go test -run TestLiveCapture -v ./internal/etw   (elevated)
func TestLiveCapture(t *testing.T) {
	if os.Getenv("NW_LIVE_ETW") == "" {
		t.Skip("set NW_LIVE_ETW=1 and run elevated")
	}
	s, err := Start(0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	time.Sleep(5 * time.Second)
	got, events := s.Drain()
	var in, out uint64
	for _, v := range got {
		in += v.In
		out += v.Out
	}
	t.Logf("%d events, %d flows, %d bytes in, %d out", events, len(got), in, out)
	if events == 0 {
		t.Error("no events seen")
	}
}
