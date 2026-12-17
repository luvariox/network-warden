package main

import (
	"encoding/json"
	"strconv"
	"sync"
	"time"
)

// DataMeter counts the bytes Network Warden itself uses, per category, so the
// dashboard can show a live "data used by monitoring" meter.
type DataMeter struct {
	mu      sync.Mutex
	hour    map[string]float64 // current hour
	hourKey int64
	day     map[string]float64 // today
	dayKey  string
	last    map[string]float64 // previous full hour
	month   float64
	monthK  string
}

// NewDataMeter creates an empty meter.
func NewDataMeter() *DataMeter {
	return &DataMeter{hour: map[string]float64{}, day: map[string]float64{}, last: map[string]float64{}}
}

// Add records bytes for a category (probes, apps, traces, checks, speed).
func (d *DataMeter) Add(cat string, bytes float64) {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	h := now.Unix() / 3600
	if h != d.hourKey {
		if d.hourKey != 0 {
			d.last = d.hour
		}
		d.hour, d.hourKey = map[string]float64{}, h
	}
	if k := now.Format("2006-01-02"); k != d.dayKey {
		d.day, d.dayKey = map[string]float64{}, k
	}
	if k := now.Format("2006-01"); k != d.monthK {
		d.month, d.monthK = 0, k
	}
	d.hour[cat] += bytes
	d.day[cat] += bytes
	d.month += bytes
}

// UsageView is the API view of the meter.
type UsageView struct {
	ThisHourMB  float64            `json:"thisHourMB"`
	LastHourMB  float64            `json:"lastHourMB"`
	TodayMB     float64            `json:"todayMB"`
	MonthMB     float64            `json:"monthMB"`
	ByCategory  map[string]float64 `json:"byCategoryTodayMB"`
	EstimateMBh float64            `json:"estimateMBPerHour"`
}

// View returns a snapshot.
func (d *DataMeter) View() UsageView {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := UsageView{ByCategory: map[string]float64{}}
	for k, b := range d.hour {
		v.ThisHourMB += b / 1e6
		_ = k
	}
	for _, b := range d.last {
		v.LastHourMB += b / 1e6
	}
	for k, b := range d.day {
		v.TodayMB += b / 1e6
		v.ByCategory[k] = b / 1e6
	}
	v.MonthMB = d.month / 1e6
	return v
}

func (d *DataMeter) restore(raw string) {
	var s struct {
		Month string  `json:"month"`
		Bytes float64 `json:"bytes"`
		Day   string  `json:"day"`
		ByDay map[string]float64
	}
	if json.Unmarshal([]byte(raw), &s) != nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if s.Month == time.Now().Format("2006-01") {
		d.month, d.monthK = s.Bytes, s.Month
	}
	if s.Day == time.Now().Format("2006-01-02") && s.ByDay != nil {
		d.day, d.dayKey = s.ByDay, s.Day
	}
}

func (d *DataMeter) snapshot() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, _ := json.Marshal(map[string]any{"month": d.monthK, "bytes": d.month, "day": d.dayKey, "ByDay": d.day})
	return string(b)
}

func (e *Engine) saveUsage() {
	e.store.SetMeta("usage", e.usage.snapshot())
	e.store.SetMeta("usage_saved", strconv.FormatInt(time.Now().Unix(), 10))
}

func (e *Engine) autoTargetCounts() map[string]int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := map[string]int{}
	for _, t := range e.autoTargetsLocked() {
		if g := e.cfg.group(t.Group); g != nil {
			out[g.Role]++
		}
	}
	return out
}
