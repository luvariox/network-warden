package win

import (
	"testing"
	"unsafe"
)

// WLAN_BSS_ENTRY is 360 bytes on 64-bit Windows, with the IE offset/size at the
// end (wlanapi.h). A wrong layout would read garbage for every nearby network.
func TestBssEntryLayout(t *testing.T) {
	var e wlanBssEntry
	if s := unsafe.Sizeof(e); s != 360 {
		t.Fatalf("size %d, want 360", s)
	}
	for name, got := range map[string]uintptr{
		"PhyID": unsafe.Offsetof(e.PhyID), "Bssid": unsafe.Offsetof(e.Bssid), "BssType": unsafe.Offsetof(e.BssType),
		"Rssi": unsafe.Offsetof(e.Rssi), "LinkQuality": unsafe.Offsetof(e.LinkQuality), "BeaconPeriod": unsafe.Offsetof(e.BeaconPeriod),
		"Timestamp": unsafe.Offsetof(e.Timestamp), "Capability": unsafe.Offsetof(e.Capability), "ChCenterFreqKHz": unsafe.Offsetof(e.ChCenterFreqKHz),
		"IeOffset": unsafe.Offsetof(e.IeOffset), "IeSize": unsafe.Offsetof(e.IeSize),
	} {
		want := map[string]uintptr{"PhyID": 36, "Bssid": 40, "BssType": 48, "Rssi": 56, "LinkQuality": 60, "BeaconPeriod": 66,
			"Timestamp": 72, "Capability": 88, "ChCenterFreqKHz": 92, "IeOffset": 352, "IeSize": 356}[name]
		if got != want {
			t.Errorf("%s at %d, want %d", name, got, want)
		}
	}
	if c, b := FreqToChannel(2437000); c != 6 || b != 2.4 {
		t.Error("2437 MHz", c, b)
	}
	if c, b := FreqToChannel(5180000); c != 36 || b != 5 {
		t.Error("5180 MHz", c, b)
	}
	if c, b := FreqToChannel(5975000); c != 5 || b != 6 {
		t.Error("5975 MHz", c, b)
	}
}
