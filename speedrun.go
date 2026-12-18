package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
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
	cc, key, metered := e.net.Country, e.net.Key, e.net.Metered
	plan, planUp := cfg.Speed.PlanDownMbps, cfg.Speed.PlanUpMbps
	if p := cfg.netPrefs(e.net.Key).Plan; p.DownMbps > 0 {
		plan, planUp = p.DownMbps, p.UpMbps
	}
	e.mu.RUnlock()
	if mode == "" {
		mode = cfg.Speed.Mode
	}
	o := speed.Options{Mode: speed.Mode(mode), PhaseSec: cfg.Speed.PhaseSec, Streams: cfg.Speed.Streams,
		PlanDownMbps: plan, PlanUpMbps: planUp, AllowMLab: cfg.Speed.AllowMLab}
	o.KnownDownMbps, o.KnownUpMbps = s.knownSpeed(key)
	switch {
	case cfg.Speed.MaxTestMB > 0:
		o.MaxMB = cfg.Speed.MaxTestMB
	case cfg.Speed.MaxTestMB == 0:
		o.MaxMB = autoMaxMB[o.Mode]
		// a full test runs every measurement for its whole time, except on a
		// metered connection (phone hotspot, limited plan)
		if o.Mode == speed.Full && !isMetered(metered) {
			o.MaxMB = 0
		}
	}
	s.mu.Lock()
	o.Domestic = s.servers["dom:"+cc]
	o.International = s.servers["intl"]
	if c := s.servers["cache"]; len(c) > 0 {
		o.Cache = &c[0]
	}
	s.mu.Unlock()
	return o
}

func (s *SpeedManager) prepareServers() {
	s.e.mu.RLock()
	cc, myASN, isp := s.e.net.Country, s.e.net.ASN, s.e.net.ISP
	s.e.mu.RUnlock()
	s.mu.Lock()
	_, haveIntl := s.servers["intl"]
	s.mu.Unlock()
	if cc != "" { // refreshed every test: servers come and go, and a down one would spoil a route
		if list, err := speed.OoklaServers(geo.CountryName(cc), 10, true); err == nil {
			list = reachableServers(list)
			classifyRoutes(list, myASN, lookupASN)
			list = append(ispServers(list, isp, myASN), list...)
			s.mu.Lock()
			s.servers["dom:"+cc] = list
			s.mu.Unlock()
		}
	}
	// who serves the Google file right now (it can change, so look every time)
	c := speed.GoogleCache
	c.Note = cacheNote(c.Host, myASN, lookupASN)
	s.mu.Lock()
	s.servers["cache"] = []speed.Server{c}
	s.mu.Unlock()
	if !haveIntl {
		// Singapore is the best-connected hub for most of Asia; Frankfurt otherwise.
		hub := "Singapore"
		if cc != "" && !asian[cc] {
			hub = "Frankfurt"
		}
		if list, err := speed.OoklaServers(hub, 5, false); err == nil {
			list = reachableServers(list)
			s.mu.Lock()
			s.servers["intl"] = list
			s.mu.Unlock()
		}
	}
}

// lookupASN resolves a host and returns the network that owns its address.
func lookupASN(host string) geo.ASNInfo {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return geo.ASNInfo{}
	}
	return geo.Lookup(ips[0])
}

// reachableServers drops servers that don't accept a connection right now, so
// a route isn't measured against a server that's down (checked in parallel).
func reachableServers(list []speed.Server) []speed.Server {
	ok := make([]bool, len(list))
	var wg sync.WaitGroup
	for i, s := range list {
		u, err := url.Parse(s.DownURL)
		if err != nil {
			continue
		}
		wg.Add(1)
		go func(i int, hostport string) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", hostport, 3*time.Second)
			if err == nil {
				c.Close()
				ok[i] = true
			}
		}(i, net.JoinHostPort(u.Hostname(), nonEmpty(u.Port(), "443")))
	}
	wg.Wait()
	var out []speed.Server
	for i, s := range list {
		if ok[i] {
			out = append(out, s)
		}
	}
	return out
}

// ispServers looks for a test server inside your own ISP by searching for its
// name, when none of the nearest servers is.
func ispServers(have []speed.Server, isp, myASN string) []speed.Server {
	for _, s := range have {
		if s.Route == "isp" {
			return nil
		}
	}
	if isp == "" || myASN == "" {
		return nil
	}
	// the full name first, then its first word ("Example Online Ltd" -> "Example");
	// the network check below keeps only servers really inside your ISP
	queries := []string{isp}
	if f := strings.Fields(isp); len(f) > 1 && len(f[0]) >= 3 {
		queries = append(queries, f[0])
	}
	var found []speed.Server
	for _, q := range queries {
		if l, err := speed.OoklaServers(q, 5, true); err == nil {
			found = append(found, l...)
		}
	}
	found = reachableServers(found)
	classifyRoutes(found, myASN, lookupASN)
	var out []speed.Server
	for _, s := range found {
		if s.Route == "isp" {
			out = append(out, s)
		}
	}
	return out
}

// classifyRoutes marks in-country servers hosted inside your ISP ("isp") or by
// another network in your country, reached over the local exchange ("exchange").
// Servers are sorted so each route's first server is the one used.
func classifyRoutes(list []speed.Server, myASN string, lookup func(string) geo.ASNInfo) {
	for i := range list {
		info := lookup(list[i].Host)
		switch {
		case info.ASN == "":
		case myASN != "" && info.ASN == myASN:
			list[i].Route, list[i].Note = "isp", "hosted by your ISP"
		default:
			list[i].Route, list[i].Note = "exchange", "hosted by "+nonEmpty(info.ShortName(), "AS"+info.ASN)
		}
	}
}

// cacheNote says who serves the cache test file: your ISP (a cache inside its
// network) or the content company itself.
func cacheNote(host, myASN string, lookup func(string) geo.ASNInfo) string {
	info := lookup(host)
	switch {
	case info.ASN == "":
		return ""
	case myASN != "" && info.ASN == myASN:
		return "served from a cache inside your ISP"
	default:
		return "served by " + nonEmpty(info.ShortName(), "AS"+info.ASN) + " (no cache inside your ISP was used)"
	}
}

var asian = map[string]bool{"BD": true, "IN": true, "PK": true, "NP": true, "LK": true, "BT": true, "MM": true, "TH": true, "MY": true, "SG": true, "ID": true,
	"PH": true, "VN": true, "KH": true, "LA": true, "CN": true, "HK": true, "TW": true, "JP": true, "KR": true, "MN": true, "AU": true, "NZ": true, "MV": true}

// monthMB is the data used by speed tests this calendar month.
// autoMaxMB is the default data limit per test type (a 1 Gbps line would otherwise
// use over 1 GB for even the quick test). Full only uses it on metered connections.
var autoMaxMB = map[speed.Mode]float64{speed.Quick: 400, speed.Standard: 800, speed.Full: 1200}

func isMetered(cost string) bool { return cost == "fixed" || cost == "variable" }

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
	if cfg.Speed.MaxTestMB == 0 && (mode == "full" || (mode == "" && cfg.Speed.Mode == "full")) {
		s.e.metered() // fresh: a full test only has no data limit on an unmetered connection
	}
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
