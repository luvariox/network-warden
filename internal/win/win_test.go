package win

import (
	"net"
	"testing"
	"time"
	"unsafe"
)

func TestStructSizes(t *testing.T) {
	if s := unsafe.Sizeof(wlanBssEntry{}); s != 360 {
		t.Fatalf("WLAN_BSS_ENTRY size %d, want 360", s)
	}
	if s := unsafe.Sizeof(wlanInterfaceInfo{}); s != 532 {
		t.Fatalf("WLAN_INTERFACE_INFO size %d, want 532", s)
	}
	// WLAN_CONNECTION_ATTRIBUTES: 4+4+512 + assoc(36+4+6+2pad+4+4+4+4+4=68) + sec(16) = 604
	if s := unsafe.Sizeof(wlanConnectionAttributes{}); s != 604 {
		t.Fatalf("WLAN_CONNECTION_ATTRIBUTES size %d, want 604", s)
	}
}

func TestFreqToChannel(t *testing.T) {
	cases := []struct {
		khz  uint32
		ch   int
		band float64
	}{{2412000, 1, 2.4}, {2437000, 6, 2.4}, {2484000, 14, 2.4}, {5180000, 36, 5}, {5745000, 149, 5}, {5955000, 1, 6}, {6115000, 33, 6}, {900000, 0, 0}}
	for _, c := range cases {
		ch, b := FreqToChannel(c.khz)
		if ch != c.ch || b != c.band {
			t.Errorf("%d kHz -> %d/%v, want %d/%v", c.khz, ch, b, c.ch, c.band)
		}
	}
}

func TestLiveTablesDoNotCrash(t *testing.T) {
	conns, err := Connections()
	if err != nil {
		t.Fatal(err)
	}
	if len(conns) == 0 {
		t.Fatal("no sockets at all? expected at least listening ones")
	}
	for _, c := range conns[:min(5, len(conns))] {
		if c.LocalPort == 0 && c.Proto == "tcp" && c.State == "listen" {
			t.Errorf("listening socket on port 0: %+v", c)
		}
		_ = Process(c.PID)
	}
	if _, err := Neighbours(); err != nil {
		t.Fatal(err)
	}
	a := ReadAdapter()
	_ = ReadWiFi(true)
	_ = ReadLocationConsent()
	if a.Found && a.Gateway != "" {
		r := Echo(net.ParseIP(a.Gateway), 0, 32, false, 2*time.Second)
		t.Logf("gateway %s ping ok=%v rtt=%v", a.Gateway, r.OK, r.RTT)
	}
}
