package main

import (
	"strings"
	"testing"

	"github.com/luvariox/network-warden/internal/win"
)

func ap(ssid string, ch int, band float64, width, center, rssi int) win.WiFiAP {
	if center == 0 {
		center = ch
	}
	return win.WiFiAP{SSID: ssid, BSSID: ssid + "-" + itoaT(ch), Channel: ch, BandGHz: band, WidthMHz: width, Center: center, RSSI: rssi}
}

func itoaT(n int) string { return strings.Repeat("x", n%7) }

func TestSpanAndIEs(t *testing.T) {
	if s := span(ap("a", 36, 5, 80, 42, -50)); len(s) != 4 || s[0] != 36 || s[3] != 48 {
		t.Fatal("80 MHz span", s)
	}
	if s := span(ap("a", 36, 5, 160, 50, -50)); len(s) != 8 || s[7] != 64 {
		t.Fatal("160 MHz span", s)
	}
	if s := span(ap("a", 6, 2.4, 20, 0, -50)); len(s) != 1 {
		t.Fatal(s)
	}
	// HT operation: primary 36, secondary above, any width -> 40 MHz centred on 38
	ht := []byte{61, 22, 36, 0x05}
	ht = append(ht, make([]byte, 20)...)
	// VHT operation: 80 MHz, centre 42
	vht := []byte{192, 5, 1, 42, 0, 0, 0}
	if w, c := win.ParseIEsForTest(append(ht, vht...), 36); w != 80 || c != 42 {
		t.Fatal("ht+vht", w, c)
	}
	if w, c := win.ParseIEsForTest(ht, 36); w != 40 || c != 38 {
		t.Fatal("ht", w, c)
	}
	if w, _ := win.ParseIEsForTest([]byte{61, 200, 1}, 1); w != 20 {
		t.Fatal("truncated IE must be ignored")
	}
}

func TestWiFiChannelAdvice(t *testing.T) {
	// on 2.4 GHz channel 6 with strong neighbours on 5-7; channel 1 and 11 nearly empty
	mine := ap("Home", 6, 2.4, 20, 0, -45)
	mine.Mine = true
	w := win.WiFiInfo{Connected: true, SSID: "Home", Channel: 6, BandGHz: 2.4, RSSI: -45, Neighbours: []win.WiFiAP{
		mine,
		ap("N1", 6, 2.4, 20, 0, -50), ap("N2", 6, 2.4, 20, 0, -55), ap("N3", 7, 2.4, 20, 0, -52), ap("N4", 5, 2.4, 20, 0, -60),
		ap("Far", 11, 2.4, 20, 0, -92),
		ap("Home", 44, 5, 80, 42, -58), // same router, 5 GHz radio
	}}
	a := analyzeWiFi(w)
	var b24 *BandAnalysis
	for i := range a.Bands {
		if a.Bands[i].BandGHz == 2.4 {
			b24 = &a.Bands[i]
		}
	}
	if b24 == nil || b24.Current != 6 || b24.Best == 6 || b24.Best == 0 || b24.CurrentLoad < 2 {
		t.Fatalf("%+v", b24)
	}
	if !strings.Contains(b24.Advice, "crowded") {
		t.Error(b24.Advice)
	}
	if b24.Networks != 5 {
		t.Error("own 5 GHz radio or own AP counted as a neighbour:", b24.Networks)
	}
	tips := strings.Join(a.Tips, " ")
	if !strings.Contains(tips, "5/6 GHz") {
		t.Error("should suggest the router's 5 GHz network:", tips)
	}
	// quiet channel: no change
	w.Neighbours = []win.WiFiAP{mine, ap("Far", 1, 2.4, 20, 0, -90)}
	a = analyzeWiFi(w)
	if !strings.Contains(a.Bands[0].Advice, "quiet") {
		t.Error(a.Bands[0].Advice)
	}
	// 5 GHz 80 MHz: neighbours fill 36-48, suggest another non-DFS block (149)
	m5 := ap("Home", 36, 5, 80, 42, -50)
	m5.Mine = true
	w = win.WiFiInfo{Connected: true, SSID: "Home", Channel: 36, BandGHz: 5, WidthMHz: 80, Center: 42, Neighbours: []win.WiFiAP{
		m5, ap("A", 36, 5, 80, 42, -50), ap("B", 44, 5, 80, 42, -55), ap("C", 52, 5, 80, 58, -70),
	}}
	a = analyzeWiFi(w)
	if b := a.Bands[0]; b.Best != 149 && b.Best != 100 && b.Best != 116 && b.Best != 132 {
		t.Fatalf("5 GHz best %d (%s)", b.Best, b.Advice)
	} else if b.Best != 149 {
		t.Errorf("should prefer the non-DFS quiet block 149, got %d", b.Best)
	}
	// nothing connected: still lists bands, no advice
	a = analyzeWiFi(win.WiFiInfo{Neighbours: []win.WiFiAP{ap("X", 1, 2.4, 20, 0, -60)}})
	if len(a.Bands) != 1 || a.Bands[0].Advice != "" {
		t.Errorf("%+v", a)
	}
}
