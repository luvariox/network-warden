package trace

// Continuous per-hop tracking ("MTR"): the path to a target is discovered once,
// then every hop is pinged on each round. Per-hop loss and latency over time show
// exactly where on the path trouble starts — evidence an ISP can act on.

import (
	"net"
	"sync"
	"time"

	"github.com/luvariox/network-warden/internal/geo"
	"github.com/luvariox/network-warden/internal/win"
)

// HopStats is the rolling view of one hop.
type HopStats struct {
	TTL     int     `json:"ttl"`
	IP      string  `json:"ip"`
	Host    string  `json:"host,omitempty"`
	ASN     string  `json:"asn,omitempty"`
	ASName  string  `json:"asName,omitempty"`
	Sent    int     `json:"sent"`
	Recv    int     `json:"recv"`
	LossPct float64 `json:"lossPct"`
	Last    float64 `json:"last"`
	Avg     float64 `json:"avg"`
	Best    float64 `json:"best"`
	Worst   float64 `json:"worst"`
	sum     float64
	// recent window for "is it bad right now"
	win []bool
}

// MTR tracks the path to one destination.
type MTR struct {
	mu        sync.Mutex
	Dest      net.IP
	Name      string
	hops      []*HopStats
	reached   bool
	pathAt    time.Time
	rounds    int
	rediscovr time.Duration
}

// NewMTR creates a tracker. The path is rediscovered every rediscover interval
// (routes change) or when the hop list is empty.
func NewMTR(name string, dest net.IP, rediscover time.Duration) *MTR {
	if rediscover <= 0 {
		rediscover = 30 * time.Minute
	}
	return &MTR{Name: name, Dest: dest, rediscovr: rediscover}
}

func (m *MTR) discover() {
	r := Run(m.Dest, 30, 1, 1500*time.Millisecond)
	hops := make([]*HopStats, 0, len(r.Hops))
	for _, h := range r.Hops {
		hops = append(hops, &HopStats{TTL: h.TTL, IP: h.IP, Host: h.Host, ASN: h.ASN, ASName: geo.ShortOrgName(h.ASName), Best: -1})
	}
	m.mu.Lock()
	// keep statistics for hops whose address didn't change
	old := map[string]*HopStats{}
	for _, h := range m.hops {
		if h.IP != "" {
			old[h.IP] = h
		}
	}
	for i, h := range hops {
		if o, ok := old[h.IP]; ok && h.IP != "" {
			o.TTL = h.TTL
			hops[i] = o
		}
	}
	m.hops, m.reached, m.pathAt = hops, r.Reached, time.Now()
	m.mu.Unlock()
}

// Round pings every hop once (concurrently) and updates statistics.
func (m *MTR) Round() {
	m.mu.Lock()
	need := len(m.hops) == 0 || time.Since(m.pathAt) > m.rediscovr
	m.mu.Unlock()
	if need {
		m.discover()
	}
	m.mu.Lock()
	hops := append([]*HopStats(nil), m.hops...)
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, h := range hops {
		if h.IP == "" {
			continue
		}
		wg.Add(1)
		go func(h *HopStats) {
			defer wg.Done()
			// TTL-limited probe toward the destination: this measures the hop the
			// same way traceroute does (routers often ignore pings to themselves).
			r := win.Echo(m.Dest, h.TTL, 32, false, 1500*time.Millisecond)
			ok := (r.OK || r.Status == win.IPTTLExpiredTransit) && r.From != nil && r.From.String() == h.IP
			m.mu.Lock()
			defer m.mu.Unlock()
			h.Sent++
			h.win = append(h.win, ok)
			if len(h.win) > 60 {
				h.win = h.win[len(h.win)-60:]
			}
			if ok {
				ms := float64(r.RTT.Microseconds()) / 1000
				h.Recv++
				h.Last = ms
				h.sum += ms
				h.Avg = h.sum / float64(h.Recv)
				if h.Best < 0 || ms < h.Best {
					h.Best = ms
				}
				if ms > h.Worst {
					h.Worst = ms
				}
			}
			h.LossPct = 100 * float64(h.Sent-h.Recv) / float64(h.Sent)
		}(h)
	}
	wg.Wait()
	m.mu.Lock()
	m.rounds++
	m.mu.Unlock()
}

// Snapshot is a copy of the current state for the API.
type Snapshot struct {
	Name    string     `json:"name"`
	Dest    string     `json:"dest"`
	Reached bool       `json:"reached"`
	Rounds  int        `json:"rounds"`
	PathAt  int64      `json:"pathAt"`
	Hops    []HopStats `json:"hops"`
	// FirstBadHop is the first hop from which recent loss persists all the way to
	// the end of the path (0 = none). Isolated loss on one router is ignored, as
	// routers often deprioritise answering probes.
	FirstBadHop int    `json:"firstBadHop"`
	Verdict     string `json:"verdict"`
}

// Snapshot returns the current statistics.
func (m *MTR) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := Snapshot{Name: m.Name, Dest: m.Dest.String(), Reached: m.reached, Rounds: m.rounds, PathAt: m.pathAt.UnixMilli()}
	recent := make([]float64, len(m.hops))
	for i, h := range m.hops {
		c := *h
		c.win = nil
		if c.Best < 0 {
			c.Best = 0
		}
		s.Hops = append(s.Hops, c)
		recent[i] = -1
		if len(h.win) >= 5 {
			lost := 0
			for _, ok := range h.win {
				if !ok {
					lost++
				}
			}
			recent[i] = 100 * float64(lost) / float64(len(h.win))
		}
	}
	s.FirstBadHop = FirstPersistentLoss(s.Hops, recent, 10)
	switch {
	case s.FirstBadHop > 0:
		h := s.Hops[s.FirstBadHop-1]
		who := h.IP
		if h.ASName != "" {
			who += " (" + h.ASName + ")"
		}
		s.Verdict = "Packet loss starts at hop " + itoa(h.TTL) + " — " + who + " — and continues to the destination."
	case s.Rounds == 0:
		s.Verdict = "Collecting…"
	default:
		s.Verdict = "No persistent loss on the path."
	}
	return s
}

// FirstPersistentLoss returns the 1-based index of the first hop whose recent loss
// is ≥ threshold and stays ≥ threshold on every later answering hop. recent[i] < 0
// means "not enough data". Returns 0 when there's none.
func FirstPersistentLoss(hops []HopStats, recent []float64, threshold float64) int {
	for i := range hops {
		if hops[i].IP == "" || recent[i] < threshold {
			continue
		}
		persist, any := true, false
		for j := i + 1; j < len(hops); j++ {
			if hops[j].IP == "" || recent[j] < 0 {
				continue
			}
			any = true
			if recent[j] < threshold {
				persist = false
				break
			}
		}
		if persist && (any || i == len(hops)-1) {
			return i + 1
		}
	}
	return 0
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	p := len(b)
	neg := i < 0
	if neg {
		i = -i
	}
	for i > 0 {
		p--
		b[p] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		p--
		b[p] = '-'
	}
	return string(b[p:])
}
