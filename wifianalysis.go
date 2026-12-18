package main

// Wi-Fi analyzer: which channels nearby networks use, how crowded each channel
// is (weighted by how strong those networks are here) and which channel would
// be quieter for your router. Everything is worked out on this PC from Windows'
// Wi-Fi scan; nothing is sent anywhere.

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/luvariox/network-warden/internal/win"
)

// ChannelLoad is how busy one 20 MHz channel is.
type ChannelLoad struct {
	Channel  int     `json:"channel"`
	Load     float64 `json:"load"`     // sum of overlapping networks, each weighted 0–1 by signal
	Networks int     `json:"networks"` // networks overlapping it
	DFS      bool    `json:"dfs,omitempty"`
	Yours    bool    `json:"yours,omitempty"` // your router uses it
}

// BandAnalysis is the picture for one band.
type BandAnalysis struct {
	BandGHz     float64       `json:"bandGHz"`
	Channels    []ChannelLoad `json:"channels"`
	Networks    int           `json:"networks"`              // other networks seen on this band
	Current     int           `json:"current,omitempty"`     // your router's primary channel here
	CurrentLoad float64       `json:"currentLoad,omitempty"` // crowding on your channel(s)
	Best        int           `json:"best,omitempty"`        // quietest channel for your width
	BestLoad    float64       `json:"bestLoad"`
	Advice      string        `json:"advice,omitempty"`
}

// WiFiAnalysis is shown on the Wi-Fi page.
type WiFiAnalysis struct {
	Bands []BandAnalysis `json:"bands"`
	Tips  []string       `json:"tips,omitempty"`
}

// signalWeight: a network at -50 dBm or stronger counts fully, one at -95 dBm
// not at all. Weak far-away networks barely interfere.
func signalWeight(rssi int) float64 {
	return math.Max(0, math.Min(1, float64(rssi+95)/45))
}

// span lists the 20 MHz channels an access point occupies.
func span(ap win.WiFiAP) []int {
	w := ap.WidthMHz
	if w <= 20 || ap.Center == 0 {
		return []int{ap.Channel}
	}
	half := w/10 - 2 // in channel numbers: 40 MHz -> ±2, 80 -> ±6, 160 -> ±14
	var out []int
	for c := ap.Center - half; c <= ap.Center+half; c += 4 {
		out = append(out, c)
	}
	return out
}

// overlap24 is how much two 2.4 GHz channels interfere (they're 5 MHz apart but
// 20 MHz wide): the same channel fully, 4 or more apart not at all.
func overlap24(a, b int) float64 {
	d := math.Abs(float64(a - b))
	if d >= 5 {
		return 0
	}
	return 1 - d/5
}

var (
	ch24 = []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13}
	ch5  = []int{36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165}
	// 5 GHz channels that need radar detection (DFS): routers may avoid or leave them
	dfs5 = map[int]bool{52: true, 56: true, 60: true, 64: true, 100: true, 104: true, 108: true, 112: true, 116: true, 120: true,
		124: true, 128: true, 132: true, 136: true, 140: true, 144: true}
	// 80 MHz blocks (centre channel) available on 5 GHz
	blocks80 = []int{42, 58, 106, 122, 138, 155}
)

// analyzeWiFi builds the per-band picture. mine is the connected access point;
// networks with the same name as yours are treated as your own (other radios or
// mesh points of your router) and don't count as interference.
func analyzeWiFi(w win.WiFiInfo) WiFiAnalysis {
	var a WiFiAnalysis
	var mine *win.WiFiAP
	others := map[float64][]win.WiFiAP{}
	yours := map[float64][]win.WiFiAP{}
	for i := range w.Neighbours {
		ap := w.Neighbours[i]
		if ap.BandGHz == 0 || ap.Channel == 0 {
			continue
		}
		switch {
		case ap.Mine:
			mine = &w.Neighbours[i]
			yours[ap.BandGHz] = append(yours[ap.BandGHz], ap)
		case w.SSID != "" && ap.SSID == w.SSID:
			yours[ap.BandGHz] = append(yours[ap.BandGHz], ap)
		default:
			others[ap.BandGHz] = append(others[ap.BandGHz], ap)
		}
	}
	if mine == nil && w.Connected && w.Channel > 0 { // the scan missed it; use the connection details
		mine = &win.WiFiAP{Channel: w.Channel, BandGHz: w.BandGHz, WidthMHz: nonZero(w.WidthMHz, 20), Center: w.Center, RSSI: w.RSSI}
	}
	for _, band := range []float64{2.4, 5, 6} {
		list := others[band]
		var ownCh []int
		for _, y := range yours[band] {
			ownCh = append(ownCh, span(y)...)
		}
		if len(list) == 0 && len(yours[band]) == 0 && (mine == nil || mine.BandGHz != band) {
			continue
		}
		b := BandAnalysis{BandGHz: band, Networks: len(list)}
		var chans []int
		switch band {
		case 2.4:
			chans = ch24
		case 5:
			chans = ch5
		default:
			for c := 1; c <= 233; c += 4 {
				chans = append(chans, c)
			}
		}
		load := func(c int) (float64, int) {
			var l float64
			n := 0
			for _, ap := range list {
				wgt := signalWeight(ap.RSSI)
				var o float64
				for _, s := range span(ap) {
					if band == 2.4 {
						o = math.Max(o, overlap24(s, c))
					} else if s == c {
						o = 1
					}
				}
				if o > 0 {
					l += o * wgt
					n++
				}
			}
			return math.Round(l*100) / 100, n
		}
		for _, c := range chans {
			l, n := load(c)
			cl := ChannelLoad{Channel: c, Load: l, Networks: n, DFS: band == 5 && dfs5[c]}
			for _, o := range ownCh {
				if o == c {
					cl.Yours = true
				}
			}
			if band == 6 && n == 0 && !cl.Yours {
				continue // 6 GHz has 59 channels; only show used ones
			}
			b.Channels = append(b.Channels, cl)
		}
		// crowding for a channel choice of a given width
		choiceLoad := func(channels []int) float64 {
			var t float64
			for _, c := range channels {
				l, _ := load(c)
				t = math.Max(t, l) // the busiest part decides
			}
			return t
		}
		if mine != nil && mine.BandGHz == band {
			b.Current = mine.Channel
			b.CurrentLoad = math.Round(choiceLoad(span(*mine))*100) / 100
			bestCh, bestL := 0, math.Inf(1)
			switch {
			case band == 2.4:
				for _, c := range []int{1, 6, 11} { // the only channels that don't overlap each other
					if l := choiceLoad([]int{c}); l < bestL-0.01 {
						bestCh, bestL = c, l
					}
				}
			case band == 5 && mine.WidthMHz >= 80:
				for _, ctr := range blocks80 {
					ap := win.WiFiAP{Channel: ctr - 6, Center: ctr, WidthMHz: 80}
					if l := choiceLoad(span(ap)); l < bestL-0.01 || (l <= bestL+0.01 && dfs5[bestCh] && !dfs5[ap.Channel]) {
						bestCh, bestL = ap.Channel, l
					}
				}
			case band == 5:
				for _, c := range ch5 {
					set := []int{c}
					if mine.WidthMHz == 40 {
						set = []int{c, c + 4}
						if (c-36)%8 != 0 && c < 149 || c >= 149 && (c-149)%8 != 0 || c == 165 {
							continue
						}
					}
					if l := choiceLoad(set); l < bestL-0.01 || (l <= bestL+0.01 && dfs5[bestCh] && !dfs5[c]) {
						bestCh, bestL = c, l
					}
				}
			}
			if bestCh != 0 {
				b.Best, b.BestLoad = bestCh, math.Round(bestL*100)/100
				b.Advice = channelAdvice(b, mine.WidthMHz)
			}
		}
		a.Bands = append(a.Bands, b)
	}
	a.Tips = wifiTips(w, mine, yours, a)
	return a
}

func channelAdvice(b BandAnalysis, width int) string {
	band := fmt.Sprintf("%g GHz", b.BandGHz)
	switch {
	case b.CurrentLoad < 0.5:
		return fmt.Sprintf("Your router's channel %d on %s is quiet. No change needed.", b.Current, band)
	case b.Best == b.Current || b.BestLoad >= b.CurrentLoad*0.7:
		return fmt.Sprintf("Channel %d on %s is shared with nearby networks, but no other channel is clearly quieter. Keep it.", b.Current, band)
	}
	msg := fmt.Sprintf("Channel %d on %s is crowded. Channel %d is quieter here", b.Current, band, b.Best)
	if width > 20 && b.BandGHz != 2.4 {
		msg += fmt.Sprintf(" (for your %d MHz width)", width)
	}
	msg += ". Change it in your router's wireless settings."
	if dfs5[b.Best] {
		msg += " It's a radar-sharing (DFS) channel: the router listens for a minute before using it and may move if it detects radar."
	}
	return msg
}

func wifiTips(w win.WiFiInfo, mine *win.WiFiAP, yours map[float64][]win.WiFiAP, a WiFiAnalysis) []string {
	var t []string
	if mine == nil {
		return t
	}
	if mine.BandGHz == 2.4 {
		best := -200
		for _, y := range yours[5] {
			best = max(best, y.RSSI)
		}
		for _, y := range yours[6] {
			best = max(best, y.RSSI)
		}
		if best > -70 {
			t = append(t, fmt.Sprintf("You're on 2.4 GHz, but your router also broadcasts on 5/6 GHz and it's strong here (%d dBm). Connecting to that is usually much faster and less crowded.", best))
		}
	}
	if mine.BandGHz == 2.4 && mine.WidthMHz >= 40 {
		for _, b := range a.Bands {
			if b.BandGHz == 2.4 && b.Networks >= 3 {
				t = append(t, "Your router uses a 40 MHz wide channel on 2.4 GHz with other networks nearby. Setting it to 20 MHz often makes the connection more stable.")
			}
		}
	}
	if w.Connected && w.RSSI != 0 && w.RSSI < -70 {
		t = append(t, fmt.Sprintf("The signal here is weak (%d dBm). Moving closer, removing obstacles, or a mesh point / access point nearer to this PC will help more than changing channels.", w.RSSI))
	}
	n := 0
	for _, y := range yours[mine.BandGHz] {
		if !y.Mine {
			n++
		}
	}
	if n > 0 {
		t = append(t, fmt.Sprintf("%d other access point(s) with your network's name are visible on this band (mesh or extenders). They're not counted as interference.", n))
	}
	sort.SliceStable(t, func(i, j int) bool { return strings.Contains(t[i], "weak") && !strings.Contains(t[j], "weak") })
	return t
}

func nonZero(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}
