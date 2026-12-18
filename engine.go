package main

import (
	"context"
	"fmt"
	"log"
	"math"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luvariox/network-warden/internal/alert"
	"github.com/luvariox/network-warden/internal/probe"
	"github.com/luvariox/network-warden/internal/store"
	"github.com/luvariox/network-warden/internal/trace"
	"github.com/luvariox/network-warden/internal/win"
)

// Sample is one raw measurement.
type Sample struct {
	T int64   `json:"t"` // unix ms
	V float32 `json:"v"` // ms, <0 = lost
}

// Stats summarise the recent window of a target.
type Stats struct {
	N      int     `json:"n"`
	Lost   int     `json:"lost"`
	Loss   float64 `json:"loss"`
	Avg    float64 `json:"avg"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
	P95    float64 `json:"p95"`
	Jitter float64 `json:"jitter"`
	Last   float64 `json:"last"`
}

// TargetState is the live state of one target.
type TargetState struct {
	T          Target
	ip         net.IP
	resolvedAt time.Time
	inFlight   atomic.Bool

	raw      []Sample
	curMin   int64
	curVals  []float32
	curLost  int
	minutes  []store.MinuteAgg
	baseline float64
	stats    Stats
	status   string
	detail   string
	out      outsideState // removed-server detection and outside checks
}

// AdapterView adds live rates to the adapter information.
type AdapterView struct {
	win.AdapterInfo
	RxMbps      float64 `json:"rxMbps"`
	TxMbps      float64 `json:"txMbps"`
	ErrPerMin   float64 `json:"errPerMin"`
	LinkChanges int     `json:"linkChanges"`
}

// Engine runs all monitoring.
type Engine struct {
	upd     updater
	stopped atomic.Bool
	// restartForUpdate shuts this copy down and swaps in the new exe (set by main)
	restartForUpdate func(newExe, version string)

	mu      sync.RWMutex
	cfg     *Config
	cfgPath string
	dataDir string
	targets map[string]*TargetState
	order   []string
	adapter AdapterView
	wifi    win.WiFiInfo

	appUsageErr string    // last error asking the helper for data use
	appUsageAt  time.Time // last successful collection
	net         NetState
	diag        Diagnosis
	issues      map[string]*issueState
	paused      bool
	started     time.Time
	store       *store.Store
	events      *store.EventLog
	alerts      *alert.Dispatcher
	speed       *SpeedManager
	lan         lanState
	sem         chan struct{}
	cancel      context.CancelFunc
	lastRun     map[string]time.Time
	running     map[string]bool

	apps       map[string]*AppState
	statusPgs  map[string]probe.StatusPage
	mtrs       map[string]*trace.MTR
	tracing    map[string]bool
	discovered []Target // country targets
	checks     ChecksView

	usage        *DataMeter
	boostUntil   time.Time
	lastNotified map[string]time.Time

	prevAdapter win.AdapterInfo
	prevAdAt    time.Time
	errHist     []errPoint

	onState func(level, tip string)
	notify  func(title, msg, level string)
}

type errPoint struct {
	t   time.Time
	sum uint64
}

// NewEngine wires everything together; Run starts it.
func NewEngine(cfg *Config, cfgPath, dataDir string, st *store.Store) *Engine {
	e := &Engine{
		cfg: cfg, cfgPath: cfgPath, dataDir: dataDir, store: st,
		targets: map[string]*TargetState{}, issues: map[string]*issueState{},
		started: time.Now(), sem: make(chan struct{}, 24),
		lastRun: map[string]time.Time{}, running: map[string]bool{},
		lastNotified: map[string]time.Time{}, apps: map[string]*AppState{},
		statusPgs: map[string]probe.StatusPage{}, mtrs: map[string]*trace.MTR{}, tracing: map[string]bool{},
		onState: func(string, string) {}, notify: func(string, string, string) {},
		usage: NewDataMeter(),
	}
	e.events = store.NewEventLog(st)
	e.alerts = alert.NewDispatcher(store.Outbox{S: st}, func(s string) { log.Print(s) })
	e.alerts.SetChannels(decryptChannels(cfg.Notify.Channels))
	e.speed = NewSpeedManager(e)
	e.syncTargets()
	for id, mins := range st.RecentMinutes(time.Now().Add(-24 * time.Hour)) {
		if ts, ok := e.targets[id]; ok {
			ts.minutes = mins
		}
	}
	return e
}

// ---------- target set ----------

func (e *Engine) autoTargetsLocked() []Target {
	var out []Target
	c := e.cfg.Checks
	hidden := e.cfg.hiddenSet()
	if c.AutoGateway && e.adapter.Gateway != "" {
		out = append(out, Target{ID: "auto-gw", Name: "Router " + e.adapter.Gateway, Group: "lan", Method: "icmp", Host: e.adapter.Gateway, Enabled: true, Auto: true})
	}
	if c.AutoISPHop && e.net.ISPHop != "" {
		out = append(out, Target{ID: "auto-isp", Name: "ISP first hop " + e.net.ISPHop, Group: "isp", Method: "icmp", Host: e.net.ISPHop, Enabled: true, Auto: true})
	}
	if c.AutoSysDNS {
		for _, d := range e.adapter.DNS {
			skip := false
			for _, t := range e.cfg.Targets {
				if t.Method == "dns" && t.Host == d {
					skip = true
				}
			}
			if !skip {
				out = append(out, Target{ID: "auto-dns-" + d, Name: "Your DNS " + d, Group: "dns", Method: "dns", Host: d, Enabled: true, Auto: true})
			}
		}
	}
	if c.CountryTargets {
		pinned := map[string]bool{}
		for _, t := range e.cfg.Targets {
			pinned[t.ID] = true
		}
		for _, t := range e.discovered {
			if !hidden[t.ID] && !pinned[t.ID] {
				out = append(out, t)
			}
		}
	}
	return out
}

func (e *Engine) syncTargets() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.syncTargetsLocked()
}

func (e *Engine) syncTargetsLocked() {
	all := append(e.autoTargetsLocked(), e.cfg.Targets...)
	seen := map[string]bool{}
	order := make([]string, 0, len(all))
	for _, t := range all {
		if seen[t.ID] {
			continue
		}
		seen[t.ID] = true
		order = append(order, t.ID)
		if ts, ok := e.targets[t.ID]; ok {
			if ts.T.Host != t.Host || ts.T.Method != t.Method || ts.T.Port != t.Port {
				ts.ip, ts.raw, ts.baseline, ts.stats, ts.status = nil, nil, 0, Stats{}, ""
			}
			ts.T = t
			continue
		}
		e.targets[t.ID] = &TargetState{T: t}
	}
	for id := range e.targets {
		if !seen[id] {
			delete(e.targets, id)
		}
	}
	e.order = order
}

// ---------- lifecycle ----------

// Start launches one probing loop per group.
func (e *Engine) Start() {
	e.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	groups := append([]Group(nil), e.cfg.Groups...)
	e.mu.Unlock()
	for _, g := range groups {
		if g.Enabled {
			go e.runGroup(ctx, g)
		}
	}
}

// Stop ends monitoring (before an update restart).
func (e *Engine) Stop() {
	e.stopped.Store(true)
	e.mu.Lock()
	if e.cancel != nil {
		e.cancel()
	}
	e.mu.Unlock()
}

// Restart applies a new group/target layout.
func (e *Engine) Restart() {
	e.mu.Lock()
	if e.cancel != nil {
		e.cancel()
	}
	e.mu.Unlock()
	e.syncTargets()
	e.Start()
}

// Run starts monitoring and the housekeeping loop.
func (e *Engine) Run() {
	e.refreshAdapter()
	e.Start()
	go e.housekeeping()
}

// SetPaused pauses or resumes all probing.
func (e *Engine) SetPaused(p bool) {
	e.mu.Lock()
	e.paused = p
	e.mu.Unlock()
	title := "Monitoring resumed"
	if p {
		title = "Monitoring paused"
	}
	e.addEvent(store.Event{Level: "info", Kind: "pause", Title: title})
	e.evaluate()
}

// Paused reports whether monitoring is paused.
func (e *Engine) Paused() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.paused
}

// Config returns a copy of the settings.
func (e *Engine) Config() *Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg.clone()
}

// ApplyConfig validates, saves and applies new settings.
func (e *Engine) ApplyConfig(c *Config, quiet bool) error {
	if err := c.validate(); err != nil {
		return err
	}
	if err := saveConfig(e.cfgPath, c); err != nil {
		return err
	}
	e.mu.Lock()
	old := e.cfg
	e.cfg = c
	e.mu.Unlock()
	if old.StartWithWindows != c.StartWithWindows {
		if err := win.SetAutostart("NetworkWarden", c.StartWithWindows, "--background"); err != nil {
			log.Printf("autostart: %v", err)
		}
	}
	e.alerts.SetChannels(decryptChannels(c.Notify.Channels))
	e.Restart()
	if !quiet {
		e.addEvent(store.Event{Level: "info", Kind: "config", Title: "Settings saved"})
	}
	return nil
}

func (e *Engine) addEvent(ev store.Event) store.Event {
	if ev.Network == "" {
		ev.Network = e.netKey()
	}
	return e.events.Add(ev)
}

// ---------- probing ----------

func (e *Engine) intervalFor(g Group) time.Duration {
	iv := time.Duration(g.IntervalSec * float64(time.Second))
	e.mu.RLock()
	boost := time.Now().Before(e.boostUntil)
	e.mu.RUnlock()
	if boost {
		if p := presetByID("high"); p != nil {
			if b, ok := p.Intervals[g.Role]; ok {
				if bd := time.Duration(b * float64(time.Second)); bd < iv {
					iv = bd
				}
			}
		}
	}
	return iv
}

func (e *Engine) runGroup(ctx context.Context, g Group) {
	first := time.Duration(g.IntervalSec * float64(time.Second))
	if first > 3*time.Second {
		first = 3 * time.Second
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(time.Duration(rand.Int63n(int64(first) + 1))):
	}
	for {
		iv := e.intervalFor(g)
		if !e.Paused() {
			e.mu.RLock()
			var list []*TargetState
			for _, id := range e.order {
				ts := e.targets[id]
				if ts != nil && ts.T.Group == g.ID && ts.T.Enabled {
					list = append(list, ts)
				}
			}
			e.mu.RUnlock()
			for i, ts := range list {
				if !ts.inFlight.CompareAndSwap(false, true) {
					continue
				}
				delay := time.Duration(0)
				if len(list) > 1 {
					spread := iv / 2
					if spread > 10*time.Second {
						spread = 10 * time.Second
					}
					delay = time.Duration(float64(spread) * float64(i) / float64(len(list)))
				}
				go func(ts *TargetState, delay time.Duration) {
					defer ts.inFlight.Store(false)
					if delay > 0 {
						select {
						case <-ctx.Done():
							return
						case <-time.After(delay):
						}
					}
					e.sem <- struct{}{}
					defer func() { <-e.sem }()
					e.probe(ts, iv)
				}(ts, delay)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(iv):
		}
	}
}

func (e *Engine) resolve(ts *TargetState) (net.IP, error) {
	e.mu.RLock()
	ip, at, t := ts.ip, ts.resolvedAt, ts.T
	e.mu.RUnlock()
	if t.Method == "http" {
		return nil, nil
	}
	if p := net.ParseIP(t.Host); p != nil {
		return p, nil
	}
	if ip != nil && time.Since(at) < 30*time.Minute {
		return ip, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", t.Host)
	if err != nil || len(ips) == 0 {
		if ip != nil {
			return ip, nil // keep the last good IP: DNS trouble must not look like packet loss
		}
		if err == nil {
			err = fmt.Errorf("no addresses")
		}
		return nil, fmt.Errorf("cannot resolve %s: %w", t.Host, err)
	}
	e.mu.Lock()
	ts.ip, ts.resolvedAt = ips[0], time.Now()
	e.mu.Unlock()
	return ips[0], nil
}

func (e *Engine) probe(ts *TargetState, iv time.Duration) {
	e.mu.RLock()
	t := ts.T
	e.mu.RUnlock()
	e.usage.Add("probes", probeBytes(t.Method))
	v := -1.0
	detail := ""
	ip, err := e.resolve(ts)
	if err != nil {
		e.noteLookup(ts, probe.NameNotFound(err), false)
		msg := err.Error()
		if probe.NameNotFound(err) {
			msg = "The name " + t.Host + " doesn't exist (DNS says no such host)"
		}
		e.record(ts, -1, msg)
		return
	}
	notFound := false
	switch t.Method {
	case "icmp":
		to := 2 * time.Second
		if iv < to {
			to = iv
		}
		if to < 900*time.Millisecond {
			to = 900 * time.Millisecond
		}
		r := win.Echo(ip, 0, 32, false, to)
		if r.OK {
			v = probe.Ms(r.RTT)
		} else {
			detail = win.IcmpStatusText(r.Status)
		}
	case "tcp":
		d, err := probe.TCP(ip, t.Port, 3*time.Second, false)
		if err == nil {
			v = probe.Ms(d)
		} else {
			detail = probe.ShortErr(err)
		}
	case "udp":
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
		if err == nil {
			r, err := probe.STUNAddr(conn, &net.UDPAddr{IP: ip, Port: t.Port}, 2*time.Second)
			conn.Close()
			if err == nil {
				v = probe.Ms(r.RTT)
			} else {
				detail = probe.ShortErr(err)
			}
		}
	case "dns":
		name := probe.DNSNames[rand.Intn(len(probe.DNSNames))]
		r, err := probe.DNS(ip.String(), name, 1, 2*time.Second)
		switch {
		case err != nil:
			detail = probe.ShortErr(err)
		case r.Rcode != 0:
			detail = fmt.Sprintf("DNS error code %d for %s", r.Rcode, name)
		default:
			v = probe.Ms(r.RTT)
			detail = "resolved " + name
		}
	case "http":
		r, err := probe.HTTP(t.Host, 10*time.Second, probe.HTTPOptions{})
		if err != nil {
			notFound = probe.NameNotFound(err)
			detail = probe.ShortErr(err)
		} else {
			detail = fmt.Sprintf("DNS %s · connect %s · TLS %s · first byte %s · HTTP %d",
				probe.FmtDur(r.DNS), probe.FmtDur(r.Connect), probe.FmtDur(r.TLS), probe.FmtDur(r.TTFB), r.Status)
			switch {
			case t.Expect != 0 && r.Status != t.Expect:
				detail = fmt.Sprintf("Got HTTP %d instead of %d — redirect, login page or interception? (%s)", r.Status, t.Expect, detail)
			case t.Expect == 0 && r.Status >= 400 && r.Status != 403 && r.Status != 405:
				detail = fmt.Sprintf("Server replied HTTP %d (%s)", r.Status, detail)
			default:
				v = probe.Ms(r.TTFB)
			}
		}
	}
	e.noteLookup(ts, notFound, v >= 0)
	e.record(ts, v, detail)
}

func (e *Engine) record(ts *TargetState, v float64, detail string) {
	if e.speed.Running() {
		return // the speed test loads the line on purpose; keep it out of history
	}
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	ts.raw = append(ts.raw, Sample{T: now.UnixMilli(), V: float32(v)})
	cut := now.Add(-15 * time.Minute).UnixMilli()
	i := 0
	for i < len(ts.raw) && ts.raw[i].T < cut {
		i++
	}
	if i > 0 {
		ts.raw = append(ts.raw[:0], ts.raw[i:]...)
	}
	if detail != "" || v >= 0 {
		ts.detail = detail
	}
	min := now.Unix() / 60 * 60
	if ts.curMin != 0 && min != ts.curMin {
		e.closeMinuteLocked(ts)
	}
	ts.curMin = min
	if v < 0 {
		ts.curLost++
	} else {
		ts.curVals = append(ts.curVals, float32(v))
	}
	e.computeStatsLocked(ts, now)
}

// MinuteOf aggregates one minute of values.
func MinuteOf(t int64, vals []float32, lost int) store.MinuteAgg {
	a := store.MinuteAgg{T: t, N: len(vals) + lost, Lost: lost}
	if len(vals) == 0 {
		return a
	}
	sorted := append([]float32(nil), vals...)
	var sum, jit float64
	for i, x := range vals {
		sum += float64(x)
		if i > 0 {
			jit += math.Abs(float64(x - vals[i-1]))
		}
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	a.Avg = float32(sum / float64(len(sorted)))
	a.Min, a.Max = sorted[0], sorted[len(sorted)-1]
	a.P50 = sorted[len(sorted)/2]
	a.P95 = sorted[int(math.Min(float64(len(sorted)-1), math.Ceil(0.95*float64(len(sorted)))-1))]
	if len(vals) > 1 {
		a.Jit = float32(jit / float64(len(vals)-1))
	}
	return a
}

// UpdateBaseline tracks "normal" latency: falls fast, rises slowly, ignores lossy minutes.
func UpdateBaseline(b float64, a store.MinuteAgg) float64 {
	if a.N == 0 || float64(a.Lost)/float64(a.N) >= 0.05 || a.N-a.Lost < 2 {
		return b
	}
	p := float64(a.P50)
	switch {
	case b == 0:
		return p
	case p < b:
		return b + 0.2*(p-b)
	}
	return b + 0.01*(p-b)
}

func (e *Engine) closeMinuteLocked(ts *TargetState) {
	if len(ts.curVals)+ts.curLost == 0 {
		return
	}
	a := MinuteOf(ts.curMin, ts.curVals, ts.curLost)
	ts.baseline = UpdateBaseline(ts.baseline, a)
	ts.minutes = append(ts.minutes, a)
	if len(ts.minutes) > 1440 {
		ts.minutes = ts.minutes[len(ts.minutes)-1440:]
	}
	ts.curVals = ts.curVals[:0]
	ts.curLost = 0
	if e.store != nil {
		host := ts.T.Host
		if ts.T.Port > 0 {
			host += ":" + strconv.Itoa(ts.T.Port)
		}
		e.store.WriteMinute(e.net.Key, store.TargetMeta{ID: ts.T.ID, Name: ts.T.Name, Group: ts.T.Group, Method: ts.T.Method, Host: host}, a)
	}
}

// flushMinutes writes the partial current minute of every target (on quit).
func (e *Engine) flushMinutes() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ts := range e.targets {
		e.closeMinuteLocked(ts)
	}
}

func (e *Engine) windowFor(ts *TargetState) time.Duration {
	w := time.Duration(e.cfg.Thresholds.WindowSec) * time.Second
	if g := e.cfg.group(ts.T.Group); g != nil {
		if min := time.Duration(g.IntervalSec*4) * time.Second; min > w {
			w = min
		}
	}
	return w
}

func (e *Engine) computeStatsLocked(ts *TargetState, now time.Time) {
	ts.stats = ComputeStats(ts.raw, now.Add(-e.windowFor(ts)).UnixMilli())
	ts.status = StatusFor(ts.stats, ts.baseline, ts.T.Method, e.cfg.Thresholds)
	if ts.out.nxCount >= nameGoneAfter {
		ts.status = "gone"
	}
	trackFailingLocked(ts, now)
}

// ComputeStats summarises samples newer than from (unix ms).
func ComputeStats(raw []Sample, from int64) Stats {
	var vals []float64
	st := Stats{}
	prev := -1.0
	var jit float64
	var jn int
	for _, s := range raw {
		if s.T < from {
			continue
		}
		st.N++
		if s.V < 0 {
			st.Lost++
			continue
		}
		x := float64(s.V)
		vals = append(vals, x)
		if prev >= 0 {
			jit += math.Abs(x - prev)
			jn++
		}
		prev = x
	}
	if n := len(raw); n > 0 {
		st.Last = float64(raw[n-1].V)
	}
	if st.N > 0 {
		st.Loss = 100 * float64(st.Lost) / float64(st.N)
	}
	if len(vals) > 0 {
		sort.Float64s(vals)
		var sum float64
		for _, x := range vals {
			sum += x
		}
		st.Avg = sum / float64(len(vals))
		st.Min, st.Max = vals[0], vals[len(vals)-1]
		st.P95 = vals[int(math.Min(float64(len(vals)-1), math.Ceil(0.95*float64(len(vals)))-1))]
	}
	if jn > 0 {
		st.Jitter = jit / float64(jn)
	}
	return st
}

// StatusFor grades a target: ok | warn | bad | down | unknown.
func StatusFor(st Stats, baseline float64, method string, th Thresholds) string {
	if st.N == 0 {
		return "unknown"
	}
	if st.Lost == st.N && (st.N >= 2 || method == "http" || method == "tcp" || method == "dns") {
		return "down"
	}
	level := 0
	raise := func(l int) {
		if l > level {
			level = l
		}
	}
	// One lost sample is only "degraded": slow checks (every 2 min) keep few
	// samples, and a single miss would otherwise read as 33% loss and turn red.
	if st.Loss >= th.LossBad && st.Lost >= 2 {
		raise(2)
	} else if st.Lost >= 1 && (st.Loss >= th.LossWarn || st.N < 5) {
		raise(1)
	}
	if baseline > 0 && st.Avg > 0 {
		fw, aw, fb, ab := th.LatFactorWarn, th.LatAddWarnMs, th.LatFactorBad, th.LatAddBadMs
		if method == "http" || method == "dns" {
			fw, aw, fb, ab = fw*1.5, aw*3, fb*1.5, ab*3
		}
		if st.Avg > baseline*fb+ab {
			raise(2)
		} else if st.Avg > baseline*fw+aw {
			raise(1)
		}
	}
	if method == "icmp" && st.N-st.Lost >= 4 {
		if st.Jitter >= th.JitterBad {
			raise(2)
		} else if st.Jitter >= th.JitterWarn {
			raise(1)
		}
	}
	return []string{"ok", "warn", "bad"}[level]
}

// ---------- housekeeping ----------

func (e *Engine) housekeeping() {
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	n := 0
	for range tk.C {
		if e.stopped.Load() {
			return
		}
		n++
		cfg := e.Config()
		paused := e.Paused()
		if !paused && cfg.Checks.Adapter && n%2 == 0 {
			e.refreshAdapter()
		}
		e.evaluate()
		if paused {
			continue
		}
		c := cfg.Checks
		min := func(m int) time.Duration { return time.Duration(m) * time.Minute }
		e.every("publicip", c.PublicIP.Enabled, min(c.PublicIP.IntervalMin), 2*time.Second, e.checkPublicIP)
		e.every("wifi", c.WiFi, 10*time.Second, 3*time.Second, e.checkWiFi)
		e.every("ipv6", c.IPv6.Enabled, min(c.IPv6.IntervalMin), 8*time.Second, e.checkIPv6)
		e.every("captive", c.Captive.Enabled, min(c.Captive.IntervalMin), 5*time.Second, e.checkCaptive)
		e.every("nat", c.NAT.Enabled, min(c.NAT.IntervalMin), 15*time.Second, e.checkNAT)
		e.every("mtu", c.MTU.Enabled, min(c.MTU.IntervalMin), 20*time.Second, e.checkMTU)
		e.every("hijack", c.DNSHijack.Enabled, min(c.DNSHijack.IntervalMin), 25*time.Second, e.checkHijack)
		e.every("doh", c.DoH.Enabled, min(c.DoH.IntervalMin), 30*time.Second, e.checkDoH)
		e.every("apps", c.Apps.Enabled, e.appInterval(min(c.Apps.IntervalMin)), 12*time.Second, e.runAppChecks)
		e.every("status", c.StatusPages.Enabled, min(c.StatusPages.IntervalMin), 20*time.Second, e.refreshStatusPages)
		e.every("isphop", c.AutoISPHop, 6*time.Hour, 6*time.Second, e.discoverISPHop)
		e.every("country", c.CountryTargets, 24*time.Hour, 45*time.Second, e.discoverCountry)
		e.every("traces", c.Traceroute.Enabled, min(c.Traceroute.IntervalMin), 90*time.Second, e.scheduledTraces)
		e.every("mtr", c.MTR, time.Duration(c.MTRIntervalSec)*time.Second, 30*time.Second, e.mtrRound)
		e.every("steam", c.SteamUpdate, 24*time.Hour, 40*time.Second, e.refreshSteam)
		e.every("thispc", c.ThisPC, 30*time.Second, 10*time.Second, e.checkThisPC)
		e.every("speed", cfg.Speed.Scheduled, time.Duration(cfg.Speed.IntervalHours)*time.Hour, time.Duration(cfg.Speed.IntervalHours)*time.Hour, func() { e.speed.Start("scheduled", "") })
		e.every("rollup", true, 10*time.Minute, 2*time.Minute, e.rollup)
		e.every("cleanup", true, 24*time.Hour, 3*time.Minute, func() {
			r := cfg.Retention
			if err := e.store.Cleanup(r.MinuteDays, r.HourDays, r.EventDays, r.DNSDays); err != nil {
				log.Printf("cleanup: %v", err)
			}
		})
		e.every("baselines", true, 5*time.Minute, 5*time.Minute, e.saveBaselines)
		e.every("usage", true, time.Minute, time.Minute, e.saveUsage)
		e.every("update", cfg.UpdateCheck, 24*time.Hour, 5*time.Minute, e.checkUpdate)
		e.every("outside", cfg.OutsideChecks, time.Minute, 3*time.Minute, e.autoOutsideChecks)
		e.every("appusage", c.AppUsage, 15*time.Second, 20*time.Second, e.pollAppUsage)
		e.every("unusualuse", c.AppUsage, time.Hour, 15*time.Minute, e.checkUnusualUsage)
		e.every("dnsblock", true, time.Minute, 30*time.Second, e.pollDNSBlock)
		e.every("weekly", cfg.Notify.WeeklySum, time.Hour, 10*time.Minute, e.maybeWeeklySummary)
		e.every("dailycsv", cfg.DailyCSV, time.Hour, 15*time.Minute, e.maybeDailyCSV)
		e.lanTick(cfg)
		e.firewallTick(cfg)
	}
}

// every runs fn at most once per interval (first after `first`), never concurrently.
func (e *Engine) every(key string, enabled bool, interval, first time.Duration, fn func()) {
	if !enabled || interval <= 0 {
		return
	}
	e.mu.Lock()
	last, ok := e.lastRun[key]
	if !ok {
		last = e.started.Add(first - interval)
		e.lastRun[key] = last
	}
	if time.Since(last) < interval || e.running[key] {
		e.mu.Unlock()
		return
	}
	e.lastRun[key] = time.Now()
	e.running[key] = true
	e.mu.Unlock()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("task %s panicked: %v", key, r)
			}
			e.mu.Lock()
			e.running[key] = false
			e.mu.Unlock()
		}()
		fn()
	}()
}

// runNow forces a periodic task to run on the next tick.
func (e *Engine) runNow(key string) {
	e.mu.Lock()
	delete(e.lastRun, key)
	e.lastRun[key] = time.Time{}
	e.mu.Unlock()
}

func (e *Engine) rollup() {
	now := time.Now().Truncate(time.Hour)
	if err := e.store.Rollup(now.Add(-3*time.Hour), now); err != nil {
		log.Printf("rollup: %v", err)
	}
}

func (e *Engine) loadBaselinesLocked(key string) {
	b := e.store.Baselines(key)
	for id, ts := range e.targets {
		ts.baseline = b[id]
	}
}

func (e *Engine) saveBaselines() {
	e.mu.RLock()
	key := e.net.Key
	m := map[string]float64{}
	for id, ts := range e.targets {
		if ts.baseline > 0 {
			m[id] = ts.baseline
		}
	}
	e.mu.RUnlock()
	if key != "" {
		e.store.SaveBaselines(key, m)
	}
}

// boost raises probing frequency for 15 minutes while a problem is investigated.
func (e *Engine) boost(why string) {
	e.mu.Lock()
	if !e.cfg.AutoBoost || e.cfg.Preset == "high" || e.cfg.Preset == "hardcore" {
		e.mu.Unlock()
		return
	}
	already := time.Now().Before(e.boostUntil)
	e.boostUntil = time.Now().Add(15 * time.Minute)
	e.mu.Unlock()
	if !already {
		e.addEvent(store.Event{Level: "info", Kind: "config", Title: "Auto-boost on for 15 minutes", Detail: "Checking more often to capture evidence: " + why})
	}
}

func orDash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}
