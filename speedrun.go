package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/luvariox/network-warden/internal/geo"
	"github.com/luvariox/network-warden/internal/speed"
	"github.com/luvariox/network-warden/internal/store"
)

// SpeedManager runs one speed test at a time with safeguards: data estimate,
// monthly cap, skip on metered connections, stop button.
type SpeedManager struct {
	e        *Engine
	mu       sync.Mutex
	running  bool
	cancel   context.CancelFunc
	progress speed.Progress
	endedAt  time.Time
	last     *speed.Result
	servers  map[string][]speed.Server // cached per country: "dom:BD" / "intl"
}

// SpeedView is the API view.
type SpeedView struct {
	Running    bool           `json:"running"`
	Progress   speed.Progress `json:"progress"`
	Last       *speed.Result  `json:"last,omitempty"`
	MonthMB    float64        `json:"monthMB"`
	CapMB      float64        `json:"capMB"`
	EstimateMB map[string]any `json:"estimateMB"`
	Metered    string         `json:"metered"`
}

// NewSpeedManager creates the manager.
func NewSpeedManager(e *Engine) *SpeedManager {
	return &SpeedManager{e: e, servers: map[string][]speed.Server{}}
}

// Running reports whether a test is in progress.
func (s *SpeedManager) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// Affecting reports whether a running or recent test still skews measurements.
func (s *SpeedManager) Affecting(window time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running || (!s.endedAt.IsZero() && time.Since(s.endedAt) < window)
}

func (s *SpeedManager) options(mode string) speed.Options {
	cfg := s.e.Config()
	e := s.e
	e.mu.RLock()
	cc, key := e.net.Country, e.net.Key
	plan := cfg.Speed.PlanDownMbps
	if p := cfg.netPrefs(e.net.Key).SpeedPlan; p > 0 {
		plan = p
	}
	e.mu.RUnlock()
	if mode == "" {
		mode = cfg.Speed.Mode
	}
	o := speed.Options{Mode: speed.Mode(mode), PhaseSec: cfg.Speed.PhaseSec, Streams: cfg.Speed.Streams,
		PlanDownMbps: plan, PlanUpMbps: cfg.Speed.PlanUpMbps, AllowMLab: cfg.Speed.AllowMLab}
	o.KnownDownMbps, o.KnownUpMbps = s.knownSpeed(key)
	switch {
	case cfg.Speed.MaxTestMB > 0:
		o.MaxMB = cfg.Speed.MaxTestMB
	case cfg.Speed.MaxTestMB == 0:
		o.MaxMB = autoMaxMB[o.Mode]
	}
	s.mu.Lock()
	o.Domestic = s.servers["dom:"+cc]
	o.International = s.servers["intl"]
	s.mu.Unlock()
	return o
}

func (s *SpeedManager) prepareServers() {
	s.e.mu.RLock()
	cc := s.e.net.Country
	s.e.mu.RUnlock()
	s.mu.Lock()
	_, haveDom := s.servers["dom:"+cc]
	_, haveIntl := s.servers["intl"]
	s.mu.Unlock()
	if !haveDom && cc != "" {
		if list, err := speed.OoklaServers(geo.CountryName(cc), 10, true); err == nil {
			s.mu.Lock()
			s.servers["dom:"+cc] = list
			s.mu.Unlock()
		}
	}
	if !haveIntl {
		// Singapore is the best-connected hub for most of Asia; Frankfurt otherwise.
		hub := "Singapore"
		if cc != "" && !asian[cc] {
			hub = "Frankfurt"
		}
		if list, err := speed.OoklaServers(hub, 5, false); err == nil {
			s.mu.Lock()
			s.servers["intl"] = list
			s.mu.Unlock()
		}
	}
}

var asian = map[string]bool{"BD": true, "IN": true, "PK": true, "NP": true, "LK": true, "BT": true, "MM": true, "TH": true, "MY": true, "SG": true, "ID": true,
	"PH": true, "VN": true, "KH": true, "LA": true, "CN": true, "HK": true, "TW": true, "JP": true, "KR": true, "MN": true, "AU": true, "NZ": true, "MV": true}

// monthMB is the data used by speed tests this calendar month.
// autoMaxMB is the default data limit per test type (a 1 Gbps line would otherwise
// use over 1 GB for even the quick test).
var autoMaxMB = map[speed.Mode]float64{speed.Quick: 400, speed.Standard: 800, speed.Full: 1200}

// knownSpeed is the last measured speed on a network, for a realistic data estimate.
func (s *SpeedManager) knownSpeed(netKey string) (down, up float64) {
	s.mu.Lock()
	if s.last != nil && s.last.Network == netKey && s.last.DownMbps > 0 {
		down, up = s.last.DownMbps, s.last.UpMbps
	}
	s.mu.Unlock()
	if down > 0 {
		return
	}
	raw, _ := s.e.store.SpeedTests(time.Now().Add(-180*24*time.Hour), time.Now().Add(time.Minute), 50)
	for _, b := range raw {
		var r speed.Result
		if json.Unmarshal(b, &r) == nil && r.Network == netKey && r.DownMbps > 0 {
			return r.DownMbps, r.UpMbps
		}
	}
	return 0, 0
}

func (s *SpeedManager) monthMB() float64 {
	now := time.Now()
	from := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
	raw, _ := s.e.store.SpeedTests(from, now.Add(time.Minute), 1000)
	var mb float64
	for _, b := range raw {
		var r speed.Result
		if json.Unmarshal(b, &r) == nil {
			mb += r.DataMB
		}
	}
	return mb
}

// View returns the state for the dashboard.
func (s *SpeedManager) View() SpeedView {
	cfg := s.e.Config()
	s.mu.Lock()
	v := SpeedView{Running: s.running, Progress: s.progress, Last: s.last, CapMB: cfg.Speed.MonthlyCapMB}
	s.mu.Unlock()
	v.MonthMB = s.monthMB()
	v.EstimateMB = map[string]any{}
	for _, m := range []string{"quick", "standard", "full"} {
		v.EstimateMB[m] = s.options(m).EstimateMB()
	}
	s.e.mu.RLock()
	v.Metered = s.e.net.Metered
	s.e.mu.RUnlock()
	return v
}

// Start begins a test. Scheduled tests respect the cap and metered setting;
// manual tests only the cap (the dashboard shows the estimate first).
func (s *SpeedManager) Start(trigger, mode string) error {
	cfg := s.e.Config()
	o := s.options(mode)
	if cfg.Speed.MonthlyCapMB > 0 && s.monthMB()+o.EstimateMB() > cfg.Speed.MonthlyCapMB {
		msg := fmt.Sprintf("This test (~%.0f MB) would go over your monthly speed-test limit of %.0f MB.", o.EstimateMB(), cfg.Speed.MonthlyCapMB)
		if trigger == "scheduled" {
			s.e.addEvent(store.Event{Level: "info", Kind: "speed", Title: "Scheduled speed test skipped", Detail: msg})
		}
		return fmt.Errorf("%s", msg)
	}
	if trigger == "scheduled" && cfg.Speed.SkipOnMetered {
		s.e.metered()
		s.e.mu.RLock()
		m := s.e.net.Metered
		s.e.mu.RUnlock()
		if m == "fixed" || m == "variable" {
			s.e.addEvent(store.Event{Level: "info", Kind: "speed", Title: "Scheduled speed test skipped", Detail: "This connection is metered (mobile data or a limited plan)."})
			return fmt.Errorf("metered connection")
		}
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return fmt.Errorf("a speed test is already running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.running, s.cancel = true, cancel
	s.progress = speed.Progress{Phase: "Preparing", Fraction: 0}
	s.mu.Unlock()
	go s.run(ctx, trigger, mode)
	return nil
}

// Stop cancels a running test.
func (s *SpeedManager) Stop() {
	s.mu.Lock()
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Unlock()
}

func (s *SpeedManager) run(ctx context.Context, trigger, mode string) {
	if mode != "quick" {
		s.prepareServers()
	}
	o := s.options(mode)
	res := speed.Run(ctx, o, func(p speed.Progress) {
		s.mu.Lock()
		s.progress = p
		s.mu.Unlock()
	})
	res.Trigger = trigger
	res.Network = s.e.netKey()
	s.e.usage.Add("speed", res.DataMB*1e6)
	s.mu.Lock()
	s.running, s.cancel, s.endedAt = false, nil, time.Now()
	s.last = &res
	s.mu.Unlock()
	s.e.store.AddSpeedTest(res.At, res.Network, res)
	data, _ := json.Marshal(res)
	if res.Error != "" {
		s.e.addEvent(store.Event{Level: "warn", Kind: "speed", Title: "Speed test failed", Detail: res.Error, Data: data})
		return
	}
	title := fmt.Sprintf("Speed test: %.0f↓ / %.0f↑ Mbps, bufferbloat %s", res.DownMbps, res.UpMbps, res.Grade)
	detail := fmt.Sprintf("Idle %.0f ms → %.0f ms while downloading, %.0f ms while uploading (+%.0f ms). Responsiveness %d RPM (%s).",
		res.IdleMs, res.DownLoaded, res.UpLoaded, res.BloatMs, res.RPM, res.RPMLabel)
	if res.SingleMbps > 0 {
		detail += fmt.Sprintf(" Single connection %.0f Mbps.", res.SingleMbps)
	}
	if res.DomDown > 0 {
		detail += fmt.Sprintf(" In-country %.0f Mbps.", res.DomDown)
	}
	if res.PlanPct > 0 {
		detail += fmt.Sprintf(" %.0f%% of your plan.", res.PlanPct)
	}
	if res.Stopped {
		title += " (stopped early)"
	}
	detail += fmt.Sprintf(" %.0f MB used.", res.DataMB)
	lvl := "info"
	if res.PlanPct > 0 && res.PlanPct < 50 {
		lvl = "warn"
	}
	s.e.addEvent(store.Event{Level: lvl, Kind: "speed", Title: title, Detail: detail, Data: data})
	s.e.maybeNotify("speed", "speed", title, detail, lvl)
}

// fetchSteamPops keeps game-server IPs current from Valve's relay list.
func fetchSteamPops() (map[string]string, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get("https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=730")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var cfg struct {
		Pops map[string]struct {
			Relays []struct {
				IPv4 string `json:"ipv4"`
			} `json:"relays"`
		} `json:"pops"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&cfg); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, p := range cfg.Pops {
		if len(p.Relays) > 0 && net.ParseIP(p.Relays[0].IPv4) != nil {
			out[k] = p.Relays[0].IPv4
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty relay list")
	}
	return out, nil
}
