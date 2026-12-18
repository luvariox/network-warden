package main

import (
	"os"
	"testing"
	"time"

	"github.com/luvariox/network-warden/internal/win"
)

// TestWiFiLive scans and analyses real nearby networks (counts only, no names).
//
//	NW_LIVE=1 go test -run TestWiFiLive -v .
func TestWiFiLive(t *testing.T) {
	if os.Getenv("NW_LIVE") == "" {
		t.Skip("set NW_LIVE=1")
	}
	err := win.ScanWiFi()
	t.Log("scan:", err)
	time.Sleep(4 * time.Second)
	w := win.ReadWiFi(true)
	t.Logf("adapter present=%v connected=%v blocked=%v networks=%d", w.Present, w.Connected, w.LocationBlocked, len(w.Neighbours))
	widths := map[int]int{}
	for _, n := range w.Neighbours {
		widths[n.WidthMHz]++
	}
	t.Log("widths:", widths)
	for _, b := range analyzeWiFi(w).Bands {
		t.Logf("%g GHz: %d networks, %d channels shown", b.BandGHz, b.Networks, len(b.Channels))
	}
}
