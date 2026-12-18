// Package speed runs speed tests against several providers and measures what a
// single number hides: latency under load (bufferbloat), responsiveness (RPM),
// packet loss under load, stability, and single- vs multi-connection speed.
package speed

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luvariox/network-warden/internal/win"
)

// Mode is how thorough a test is.
type Mode string

const (
	Quick    Mode = "quick"    // one server, multi-connection, short
	Standard Mode = "standard" // + an in-country server + single-connection download
	Full     Mode = "full"     // + international server, M-Lab (if allowed), longer phases
)

// Options configure one run.
type Options struct {
	Mode          Mode
	PhaseSec      int     // seconds per download/upload phase (0 = mode default)
	Streams       int     // parallel connections (0 = auto: 4, or 8 above 300 Mbps)
	PlanDownMbps  float64 // used for the data estimate and the report card
	PlanUpMbps    float64
	KnownDownMbps float64 // last measured on this network: makes the estimate realistic
	KnownUpMbps   float64
	MaxMB         float64  // hard data limit for the whole test (0 = none)
	AllowMLab     bool     // M-Lab publishes the IP address of every test; opt-in only
	Domestic      []Server // in-country servers, each with Route "isp" or "exchange" when known
	International []Server
	Cache         *Server // a big CDN file (often served from a cache inside the ISP)
	PingIP        net.IP  // pinged during the test (default 1.1.1.1)
}

// Server is a test endpoint.
type Server struct {
	Provider string `json:"provider"` // cloudflare | ookla | librespeed | mlab
	Name     string `json:"name"`
	Location string `json:"location,omitempty"`
	Domestic bool   `json:"domestic"`
	Route    string `json:"route,omitempty"` // isp | exchange | cache | intl
	Note     string `json:"note,omitempty"`  // e.g. who hosts it
	Host     string `json:"-"`
	DownURL  string `json:"-"`
	UpURL    string `json:"-"`
}

// Routes in the order they're shown: inside your ISP, your country's internet
// exchange (BDIX in Bangladesh), content caches, abroad.
var Routes = []string{"isp", "exchange", "cache", "intl"}

// RouteSpeed is the download speed over one route.
type RouteSpeed struct {
	Route  string  `json:"route"`
	Server string  `json:"server"`
	Note   string  `json:"note,omitempty"`
	Mbps   float64 `json:"mbps"`
}

// Phase is one measured transfer.
type Phase struct {
	Server      string  `json:"server"`
	Provider    string  `json:"provider"`
	Domestic    bool    `json:"domestic"`
	Route       string  `json:"route,omitempty"`
	Note        string  `json:"note,omitempty"`
	Direction   string  `json:"direction"` // down | up
	Streams     int     `json:"streams"`
	Mbps        float64 `json:"mbps"`
	LoadedMs    float64 `json:"loadedMs"`          // median ping while loaded
	LoadedP90Ms float64 `json:"loadedP90Ms"`       // 90th percentile while loaded
	LossPct     float64 `json:"lossPct"`           // pings lost while loaded
	Stability   float64 `json:"stability"`         // 0-100, 100 = perfectly steady
	Limited     bool    `json:"limited,omitempty"` // ended early to stay within the data limit
	Seconds     float64 `json:"seconds,omitempty"` // how long it ran
	Short       bool    `json:"short,omitempty"`   // too short to judge loss and stability
	Bytes       int64   `json:"bytes"`
	Error       string  `json:"error,omitempty"`
}

// Result is a finished test.
type Result struct {
	At         int64        `json:"at"`
	Network    string       `json:"network"`
	Mode       Mode         `json:"mode"`
	Trigger    string       `json:"trigger"`
	DownMbps   float64      `json:"downMbps"` // best multi-connection download
	UpMbps     float64      `json:"upMbps"`
	SingleMbps float64      `json:"singleMbps,omitempty"` // one connection (what a single download gets)
	DomDown    float64      `json:"domesticDownMbps,omitempty"`
	IntlDown   float64      `json:"intlDownMbps,omitempty"`
	Routes     []RouteSpeed `json:"routes,omitempty"` // download per route (full test)
	IdleMs     float64      `json:"idleMs"`
	IdleJitter float64      `json:"idleJitterMs"`
	DownLoaded float64      `json:"downLoadedMs"`
	UpLoaded   float64      `json:"upLoadedMs"`
	BloatMs    float64      `json:"bloatMs"`
	Grade      string       `json:"grade"`
	RPM        int          `json:"rpm"` // round trips per minute under load (higher = more responsive)
	RPMLabel   string       `json:"rpmLabel"`
	LossPct    float64      `json:"lossUnderLoadPct"`
	Stability  float64      `json:"stability"`
	// NoLoadVerdict: every measurement was too short to judge loss and stability
	NoLoadVerdict bool    `json:"noLoadVerdict,omitempty"`
	PlanPct       float64 `json:"planPct,omitempty"` // download as % of plan speed
	DataMB        float64 `json:"dataMB"`
	Phases        []Phase `json:"phases"`
	Stopped       bool    `json:"stopped,omitempty"`
	Error         string  `json:"error,omitempty"`
	Legacy        bool    `json:"legacy,omitempty"`
}

// A measurement shorter than this, or with fewer pings, isn't used to judge
// loss and stability under load.
const (
	MinJudgeSec   = 4.0
	MinJudgePings = 20
)

// Progress is reported while a test runs.
type Progress struct {
	Phase    string  `json:"phase"`
	Fraction float64 `json:"fraction"`
	LiveMbps float64 `json:"liveMbps"`
	LiveMs   float64 `json:"liveMs"`
	DataMB   float64 `json:"dataMB"`
}

// Cloudflare is the default provider: global anycast, no account, fair throttling.
var Cloudflare = Server{Provider: "cloudflare", Name: "Cloudflare", DownURL: "https://speed.cloudflare.com/__down?bytes=50000000", UpURL: "https://speed.cloudflare.com/__up"}

// defaults per mode
func (o *Options) phaseDur() time.Duration {
	if o.PhaseSec > 0 {
		return time.Duration(o.PhaseSec) * time.Second
	}
	switch o.Mode {
	case Quick:
		return 6 * time.Second
	case Full:
		return 12 * time.Second
	}
	return 8 * time.Second
}

// Plan lists the phases a run will execute.
func (o Options) Plan() []Phase {
	var p []Phase
	add := func(s Server, dir string, streams int) {
		p = append(p, Phase{Server: s.Name, Provider: s.Provider, Domestic: s.Domestic, Route: s.Route, Note: s.Note, Direction: dir, Streams: streams})
	}
	add(Cloudflare, "down", 0)
	add(Cloudflare, "up", 0)
	if o.Mode == Quick {
		return p
	}
	add(Cloudflare, "down", 1)
	isp, exch := o.byRoute("isp"), o.byRoute("exchange")
	if o.Mode == Standard {
		if isp != nil {
			add(*isp, "down", 0)
		} else if exch != nil {
			add(*exch, "down", 0)
		} else if len(o.Domestic) > 0 {
			add(o.Domestic[0], "down", 0)
		}
	}
	if o.Mode == Full {
		if isp != nil {
			add(*isp, "down", 0)
		}
		if exch != nil {
			add(*exch, "down", 0)
		}
		if isp == nil && exch == nil && len(o.Domestic) > 0 {
			add(o.Domestic[0], "down", 0)
		}
		if len(o.Domestic) > 0 {
			up := o.Domestic[0]
			if isp != nil {
				up = *isp
			}
			add(up, "up", 0)
		}
		if o.Cache != nil {
			add(*o.Cache, "down", 0)
		}
		if len(o.International) > 0 {
			s := o.International[0]
			s.Route = "intl"
			add(s, "down", 0)
		}
		if o.AllowMLab {
			p = append(p, Phase{Server: "M-Lab (nearest)", Provider: "mlab", Direction: "down", Streams: 1})
			p = append(p, Phase{Server: "M-Lab (nearest)", Provider: "mlab", Direction: "up", Streams: 1})
		}
	}
	return p
}

// byRoute returns the first domestic server on a route.
func (o Options) byRoute(route string) *Server {
	for i := range o.Domestic {
		if o.Domestic[i].Route == route {
			return &o.Domestic[i]
		}
	}
	return nil
}

// EstimateMB predicts data use, so the user can decide before starting.
func (o Options) EstimateMB() float64 {
	down, up := o.KnownDownMbps, o.KnownUpMbps
	if down <= 0 {
		down, up = o.PlanDownMbps, o.PlanUpMbps
	}
	if down <= 0 {
		down = 100
	}
	if up <= 0 {
		up = down / 2
	}
	sec := o.phaseDur().Seconds()
	var mb float64
	for _, ph := range o.Plan() {
		rate := down
		if ph.Direction == "up" {
			rate = up
		}
		if ph.Streams == 1 && ph.Provider != "mlab" {
			rate *= 0.6
		}
		d := sec
		if ph.Provider == "mlab" {
			d = 10
		}
		mb += rate * d / 8
	}
	if o.MaxMB > 0 && mb > o.MaxMB {
		mb = o.MaxMB
	}
	return math.Round(mb)
}

// Grade turns added latency under load into a bufferbloat grade.
func Grade(bloat float64) string {
	switch {
	case bloat < 5:
		return "A+"
	case bloat < 30:
		return "A"
	case bloat < 60:
		return "B"
	case bloat < 200:
		return "C"
	case bloat < 400:
		return "D"
	}
	return "F"
}

// RPM converts loaded latency into "round trips per minute" (IETF responsiveness).
func RPM(loadedMs float64) (int, string) {
	if loadedMs <= 0 {
		return 0, ""
	}
	r := int(60000 / loadedMs)
	switch {
	case r >= 1000:
		return r, "High"
	case r >= 300:
		return r, "Medium"
	}
	return r, "Low"
}

// Median of v.
func Median(v []float64) float64 { return pct(v, 0.5) }

func pct(v []float64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	c := append([]float64(nil), v...)
	sort.Float64s(c)
	i := int(math.Ceil(p*float64(len(c)))) - 1
	if i < 0 {
		i = 0
	}
	return c[i]
}

// StabilityScore is 100 × (1 − coefficient of variation) of throughput samples.
func StabilityScore(samples []float64) float64 {
	if len(samples) < 3 {
		return 0
	}
	var sum float64
	for _, s := range samples {
		sum += s
	}
	mean := sum / float64(len(samples))
	if mean <= 0 {
		return 0
	}
	var v float64
	for _, s := range samples {
		v += (s - mean) * (s - mean)
	}
	cv := math.Sqrt(v/float64(len(samples))) / mean
	sc := 100 * (1 - cv)
	if sc < 0 {
		sc = 0
	}
	return math.Round(sc)
}

// ---------- runner ----------

type pinger struct {
	mu    sync.Mutex
	ok    []float64
	sent  int
	lost  int
	live  float64
	stop  chan struct{}
	done  chan struct{}
	dst   net.IP
	every time.Duration
}

func startPinger(dst net.IP) *pinger {
	p := &pinger{stop: make(chan struct{}), done: make(chan struct{}), dst: dst, every: 200 * time.Millisecond}
	go func() {
		defer close(p.done)
		tk := time.NewTicker(p.every)
		defer tk.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-tk.C:
				go func() {
					r := win.Echo(p.dst, 0, 32, false, 1500*time.Millisecond)
					p.mu.Lock()
					p.sent++
					if r.OK {
						ms := float64(r.RTT.Microseconds()) / 1000
						p.ok = append(p.ok, ms)
						p.live = ms
					} else {
						p.lost++
					}
					p.mu.Unlock()
				}()
			}
		}
	}()
	return p
}

// take returns and resets the samples since the last call.
func (p *pinger) take() (vals []float64, lossPct float64) {
	vals, lossPct, _ = p.takeN()
	return
}

// takeN also returns how many pings were sent.
func (p *pinger) takeN() (vals []float64, lossPct float64, sent int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	vals, sent = p.ok, p.sent
	if p.sent > 0 {
		lossPct = 100 * float64(p.lost) / float64(p.sent)
	}
	p.ok, p.sent, p.lost = nil, 0, 0
	return
}

func (p *pinger) liveMs() float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.live
}

func (p *pinger) close() {
	close(p.stop)
	<-p.done
}

// Run executes a test. It stops early when ctx is cancelled (Result.Stopped).
func Run(ctx context.Context, o Options, progress func(Progress)) Result {
	res := Result{At: time.Now().UnixMilli(), Mode: o.Mode}
	if progress == nil {
		progress = func(Progress) {}
	}
	if o.PingIP == nil {
		o.PingIP = net.IPv4(1, 1, 1, 1)
	}
	plan := o.Plan()
	total := float64(len(plan)) + 0.5
	var dataBytes atomic.Int64
	pg := startPinger(o.PingIP)
	defer pg.close()

	progress(Progress{Phase: "Measuring idle latency", Fraction: 0.01})
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
	}
	idle, _ := pg.take()
	res.IdleMs = Median(idle)
	res.IdleJitter = jitter(idle)

	streams := o.Streams
	if streams <= 0 {
		streams = 4
		if o.PlanDownMbps > 300 {
			streams = 8
		}
	}
	dur := o.phaseDur()
	var stabilities []float64
	var loadedAll []float64
	var lossAll []float64
	for i, ph := range plan {
		if ctx.Err() != nil {
			res.Stopped = true
			break
		}
		base := (float64(i) + 0.5) / total
		label := fmt.Sprintf("%s %s", map[string]string{"down": "Download from", "up": "Upload to"}[ph.Direction], ph.Server)
		if ph.Streams == 1 && ph.Provider != "mlab" {
			label += " (single connection)"
		}
		report := func(mbps float64, frac float64) {
			progress(Progress{Phase: label, Fraction: base + frac/total, LiveMbps: mbps, LiveMs: pg.liveMs(), DataMB: float64(dataBytes.Load()) / 1e6})
		}
		n := ph.Streams
		if n == 0 {
			n = streams
		}
		ph.Streams = n
		pg.take()
		var budget int64
		if o.MaxMB > 0 {
			left := int64(o.MaxMB*1e6) - dataBytes.Load()
			budget = left / int64(len(plan)-i)
			if budget < 5e6 {
				budget = 5e6
			}
		}
		var r transferResult
		started := time.Now()
		switch ph.Provider {
		case "mlab":
			r = runNDT7(ctx, ph.Direction, &dataBytes, report)
		default:
			srv := findServer(o, ph)
			url := srv.DownURL
			if ph.Direction == "up" {
				url = srv.UpURL
			}
			r = transfer(ctx, url, ph.Direction == "up", n, dur, budget, &dataBytes, report)
			// adapt: a very fast line needs more connections to saturate
			if r.err == nil && ph.Direction == "down" && ph.Streams == streams && r.mbps > 300 && streams < 8 {
				streams = 8
			}
		}
		loaded, loss, sent := pg.takeN()
		ph.Seconds = round1(time.Since(started).Seconds())
		// loss and stability need time: 2 seconds (about a dozen pings) can't tell
		// one unlucky ping from a real problem
		ph.Short = ph.Seconds < MinJudgeSec || sent < MinJudgePings
		ph.Mbps = round1(r.mbps)
		ph.Bytes = r.bytes
		ph.LoadedMs = round1(Median(loaded))
		ph.LoadedP90Ms = round1(pct(loaded, 0.9))
		ph.LossPct = round1(loss)
		ph.Stability = StabilityScore(r.samples)
		ph.Limited = r.limited
		if r.err != nil {
			ph.Error = r.err.Error()
		}
		res.Phases = append(res.Phases, ph)
		if ph.Error == "" && ph.Mbps > 0 {
			if ph.Streams > 1 || ph.Provider == "mlab" {
				loadedAll = append(loadedAll, loaded...)
				if !ph.Short {
					stabilities = append(stabilities, ph.Stability)
					lossAll = append(lossAll, loss)
				}
			}
			switch {
			case ph.Direction == "down" && ph.Streams == 1 && ph.Provider != "mlab":
				res.SingleMbps = ph.Mbps
			case ph.Direction == "down":
				if ph.Mbps > res.DownMbps {
					res.DownMbps = ph.Mbps
				}
				if ph.Route != "" {
					res.Routes = append(res.Routes, RouteSpeed{Route: ph.Route, Server: ph.Server, Note: ph.Note, Mbps: ph.Mbps})
				}
				if ph.Domestic && ph.Mbps > res.DomDown {
					res.DomDown = ph.Mbps
				}
				if !ph.Domestic && ph.Provider != "cloudflare" && ph.Provider != "mlab" && ph.Mbps > res.IntlDown {
					res.IntlDown = ph.Mbps
				}
				if ph.Provider == "cloudflare" && ph.Streams > 1 {
					res.DownLoaded = ph.LoadedMs
				}
			case ph.Direction == "up":
				if ph.Mbps > res.UpMbps {
					res.UpMbps = ph.Mbps
				}
				if ph.Provider == "cloudflare" {
					res.UpLoaded = ph.LoadedMs
				}
			}
		}
		// let queues drain so the next phase starts from idle
		select {
		case <-ctx.Done():
		case <-time.After(800 * time.Millisecond):
		}
	}
	res.DataMB = round1(float64(dataBytes.Load()) / 1e6)
	if res.DownMbps == 0 && res.UpMbps == 0 {
		if res.Stopped {
			res.Error = "Stopped before any result"
		} else {
			res.Error = "Could not reach any speed test server"
			for _, ph := range res.Phases {
				if ph.Error != "" {
					res.Error += " (" + ph.Error + ")"
					break
				}
			}
		}
		return res
	}
	loaded := math.Max(res.DownLoaded, res.UpLoaded)
	if res.IdleMs > 0 && loaded > 0 {
		res.BloatMs = round1(math.Max(0, loaded-res.IdleMs))
	}
	res.Grade = Grade(res.BloatMs)
	res.RPM, res.RPMLabel = RPM(Median(loadedAll))
	for _, l := range lossAll {
		res.LossPct = math.Max(res.LossPct, l)
	}
	if len(stabilities) > 0 {
		res.Stability = Median(stabilities)
	} else {
		res.NoLoadVerdict = true
	}
	if o.PlanDownMbps > 0 {
		res.PlanPct = math.Round(100 * res.DownMbps / o.PlanDownMbps)
	}
	res.sanitize()
	progress(Progress{Phase: "Done", Fraction: 1, DataMB: res.DataMB})
	return res
}

// finite turns NaN/Inf (which JSON can't carry) into 0.
func finite(v *float64) {
	if math.IsNaN(*v) || math.IsInf(*v, 0) {
		*v = 0
	}
}

func (r *Result) sanitize() {
	for _, f := range []*float64{&r.DownMbps, &r.UpMbps, &r.SingleMbps, &r.DomDown, &r.IntlDown, &r.IdleMs, &r.IdleJitter,
		&r.DownLoaded, &r.UpLoaded, &r.BloatMs, &r.LossPct, &r.Stability, &r.PlanPct, &r.DataMB} {
		finite(f)
	}
	for i := range r.Phases {
		p := &r.Phases[i]
		for _, f := range []*float64{&p.Mbps, &p.LoadedMs, &p.LoadedP90Ms, &p.LossPct, &p.Stability} {
			finite(f)
		}
	}
}

func findServer(o Options, ph Phase) Server {
	all := append(append([]Server{Cloudflare}, o.Domestic...), o.International...)
	if o.Cache != nil {
		all = append(all, *o.Cache)
	}
	for _, s := range all {
		if s.Name == ph.Server && s.Provider == ph.Provider {
			return s
		}
	}
	return Cloudflare
}

func jitter(v []float64) float64 {
	if len(v) < 2 {
		return 0
	}
	var s float64
	for i := 1; i < len(v); i++ {
		s += math.Abs(v[i] - v[i-1])
	}
	return round1(s / float64(len(v)-1))
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

type transferResult struct {
	mbps    float64
	bytes   int64
	samples []float64
	limited bool
	err     error
}

type countingReader struct {
	n    *atomic.Int64
	tot  *atomic.Int64
	ctx  context.Context
	buf  []byte
	over func(int64) bool
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, io.EOF
	}
	n := copy(p, c.buf)
	c.tot.Add(int64(n))
	if c.over(c.n.Add(int64(n))) {
		return n, io.EOF
	}
	return n, nil
}

var errNoData = errors.New("server sent no data")

// transfer saturates the line with n connections for dur (or until budget bytes are
// used, if budget > 0) and measures throughput, ignoring TCP slow start.
func transfer(parent context.Context, url string, upload bool, n int, dur time.Duration, budget int64, total *atomic.Int64, report func(float64, float64)) transferResult {
	ctx, cancel := context.WithTimeout(parent, dur)
	defer cancel()
	var limited atomic.Bool
	overBudget := func(c int64) bool {
		if budget > 0 && c >= budget {
			limited.Store(true)
			cancel()
			return true
		}
		return false
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 32, ForceAttemptHTTP2: false, TLSHandshakeTimeout: 8 * time.Second}}
	// cnt is what's measured. Downloads count bytes as they arrive. Uploads count
	// a request's bytes only once the server has answered it: Windows accepts
	// several MB into its send buffer at once, so counting bytes as they're handed
	// over would report impossible speeds on short tests.
	var cnt atomic.Int64
	var sent atomic.Int64       // upload bytes handed over (for the data limit)
	var lastCredit atomic.Int64 // unix nanos of the last counted upload
	var lastErr atomic.Value
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			chunk := make([]byte, 64<<10)
			rand.Read(chunk)
			buf := make([]byte, 64<<10)
			size := int64(256 << 10) // upload request size: grows while requests finish quickly
			for ctx.Err() == nil {
				var req *http.Request
				var reqStart time.Time
				if upload {
					body := io.LimitReader(&countingReader{n: &sent, tot: total, ctx: ctx, buf: chunk, over: overBudget}, size)
					req, _ = http.NewRequestWithContext(ctx, "POST", url, body)
					req.ContentLength = size
					req.Header.Set("Content-Type", "application/octet-stream")
					reqStart = time.Now()
				} else {
					req, _ = http.NewRequestWithContext(ctx, "GET", url, nil)
				}
				req.Header.Set("User-Agent", "NetworkWarden/2.0")
				resp, err := client.Do(req)
				if err != nil {
					if ctx.Err() == nil {
						lastErr.Store(err)
						time.Sleep(300 * time.Millisecond)
					}
					continue
				}
				if resp.StatusCode >= 400 {
					lastErr.Store(fmt.Errorf("server replied HTTP %d", resp.StatusCode))
					resp.Body.Close()
					time.Sleep(500 * time.Millisecond)
					continue
				}
				if !upload {
					for {
						m, err := resp.Body.Read(buf)
						c := cnt.Add(int64(m))
						total.Add(int64(m))
						if err != nil || overBudget(c) {
							break
						}
					}
				} else {
					io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
					cnt.Add(size) // the server answered, so it received the whole request
					lastCredit.Store(time.Now().UnixNano())
					if time.Since(reqStart) < 700*time.Millisecond && size < 32<<20 {
						size *= 2
					}
				}
				resp.Body.Close()
			}
		}()
	}
	start := time.Now()
	var warmBytes int64
	var warmAt time.Time
	var samples []float64
	tk := time.NewTicker(250 * time.Millisecond)
	last, lastAt := int64(0), start
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-tk.C:
		}
		now := time.Now()
		cur := cnt.Load()
		if upload {
			overBudget(sent.Load())
		} else {
			overBudget(cur)
		}
		// slow start is over after a second, or sooner on a fast line with a data limit
		if warmAt.IsZero() && (now.Sub(start) >= time.Second || (budget > 0 && cur >= budget/5)) {
			warmBytes, warmAt = cur, now
		}
		dt := now.Sub(lastAt).Seconds()
		if dt < 0.05 { // too short to measure (and a zero interval would give NaN)
			continue
		}
		mbps := float64(cur-last) * 8 / dt / 1e6
		if !warmAt.IsZero() && now.After(warmAt) {
			samples = append(samples, mbps)
		}
		report(mbps, float64(now.Sub(start))/float64(dur))
		last, lastAt = cur, now
	}
	tk.Stop()
	wg.Wait()
	end := time.Now()
	r := transferResult{bytes: cnt.Load(), samples: samples, limited: limited.Load() && parent.Err() == nil}
	if upload && lastCredit.Load() > 0 {
		end = time.Unix(0, lastCredit.Load()) // uploads in flight at the end weren't counted
	}
	if !warmAt.IsZero() && end.Sub(warmAt) > 50*time.Millisecond && cnt.Load() > warmBytes {
		r.mbps = float64(cnt.Load()-warmBytes) * 8 / end.Sub(warmAt).Seconds() / 1e6
	}
	if r.mbps == 0 && r.bytes > 0 && end.Sub(start) > 0 { // finished before slow start was over
		r.mbps = float64(r.bytes) * 8 / end.Sub(start).Seconds() / 1e6
	}
	if r.bytes == 0 {
		if e, ok := lastErr.Load().(error); ok {
			r.err = e
		} else {
			r.err = errNoData
		}
	}
	return r
}
