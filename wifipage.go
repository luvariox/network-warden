package main

// Wi-Fi page: signal history (24 hours, one point a minute, kept on this PC),
// on-demand scans and the channel analysis.

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/luvariox/network-warden/internal/win"
)

// WiFiSample is one minute of the Wi-Fi connection.
type WiFiSample struct {
	T       int64   `json:"t"` // unix ms, start of the minute
	Signal  int     `json:"signal"`
	RSSI    int     `json:"rssi"`
	RxMbps  float64 `json:"rx"`
	TxMbps  float64 `json:"tx"`
	Channel int     `json:"ch"`
	BandGHz float64 `json:"band"`
	Roamed  bool    `json:"roamed,omitempty"` // moved to another access point this minute
}

var wifiHist struct {
	sync.Mutex
	loaded  bool
	samples []WiFiSample
	bssid   string
	saved   time.Time
}

const wifiHistKey = "wifi_history"

// recordWiFiSample keeps the weakest reading of each minute (problems matter
// more than good moments).
func (e *Engine) recordWiFiSample(w win.WiFiInfo) {
	if !w.Connected || w.LocationBlocked || w.SignalPct == 0 {
		return
	}
	wifiHist.Lock()
	defer wifiHist.Unlock()
	if !wifiHist.loaded {
		wifiHist.loaded = true
		_ = json.Unmarshal([]byte(e.store.GetMeta(wifiHistKey)), &wifiHist.samples)
	}
	now := time.Now()
	minute := now.Truncate(time.Minute).UnixMilli()
	s := WiFiSample{T: minute, Signal: w.SignalPct, RSSI: w.RSSI, RxMbps: w.RxMbps, TxMbps: w.TxMbps, Channel: w.Channel, BandGHz: w.BandGHz}
	roamed := wifiHist.bssid != "" && w.BSSID != "" && w.BSSID != wifiHist.bssid
	wifiHist.bssid = w.BSSID
	if n := len(wifiHist.samples); n > 0 && wifiHist.samples[n-1].T == minute {
		last := &wifiHist.samples[n-1]
		if s.Signal < last.Signal {
			r := last.Roamed
			*last = s
			last.Roamed = r
		}
		last.Roamed = last.Roamed || roamed
	} else {
		s.Roamed = roamed
		wifiHist.samples = append(wifiHist.samples, s)
	}
	cut := now.Add(-24 * time.Hour).UnixMilli()
	i := 0
	for i < len(wifiHist.samples) && wifiHist.samples[i].T < cut {
		i++
	}
	wifiHist.samples = wifiHist.samples[i:]
	if time.Since(wifiHist.saved) > 5*time.Minute {
		wifiHist.saved = now
		if b, err := json.Marshal(wifiHist.samples); err == nil {
			e.store.SetMeta(wifiHistKey, string(b))
		}
	}
}

func wifiHistory() []WiFiSample {
	wifiHist.Lock()
	defer wifiHist.Unlock()
	return append([]WiFiSample(nil), wifiHist.samples...)
}

// WiFiPage is what /api/wifi returns.
type WiFiPage struct {
	Info     win.WiFiInfo        `json:"info"`
	Location win.LocationConsent `json:"location"`
	Analysis WiFiAnalysis        `json:"analysis"`
	History  []WiFiSample        `json:"history"`
	ScanAt   int64               `json:"scanAt,omitempty"`
	ScanErr  string              `json:"scanError,omitempty"`
}

var lastScan struct {
	sync.Mutex
	at time.Time
}

func (e *Engine) wifiPage(scan bool) WiFiPage {
	var p WiFiPage
	if scan {
		lastScan.Lock()
		if time.Since(lastScan.at) < 10*time.Second {
			scan = false // a scan just ran; its results are fresh
		} else {
			lastScan.at = time.Now()
		}
		lastScan.Unlock()
	}
	if scan {
		if err := win.ScanWiFi(); err != nil {
			p.ScanErr = err.Error()
		} else {
			time.Sleep(4 * time.Second) // Windows fills in the results shortly after
		}
	}
	p.Info = win.ReadWiFi(true)
	p.Location = win.ReadLocationConsent()
	if !p.Info.Present {
		p.ScanErr = "" // no Wi-Fi adapter: the page says so plainly
	} else if p.ScanErr == win.ErrLocationBlocked.Error() {
		p.Info.LocationBlocked = true
		p.ScanErr = ""
	}
	p.Analysis = analyzeWiFi(p.Info)
	p.History = wifiHistory()
	if p.History == nil {
		p.History = []WiFiSample{}
	}
	if p.Analysis.Bands == nil {
		p.Analysis.Bands = []BandAnalysis{}
	}
	lastScan.Lock()
	if !lastScan.at.IsZero() {
		p.ScanAt = lastScan.at.UnixMilli()
	}
	lastScan.Unlock()
	return p
}

func (e *Engine) registerWiFiRoutes(api, post func(string, http.HandlerFunc)) {
	api("/api/wifi", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, e.wifiPage(false))
	})
	post("/api/wifi/scan", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, e.wifiPage(true))
	})
}
