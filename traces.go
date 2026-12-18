package main

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/luvariox/network-warden/internal/store"
	"github.com/luvariox/network-warden/internal/trace"
)

func (e *Engine) targetIP(t Target, ts *TargetState) net.IP {
	if t.Method == "http" {
		host := strings.TrimPrefix(strings.TrimPrefix(t.Host, "https://"), "http://")
		host = strings.Split(strings.Split(host, "/")[0], ":")[0]
		ips, err := net.LookupIP(host)
		if err != nil {
			return nil
		}
		for _, x := range ips {
			if x.To4() != nil {
				return x
			}
		}
		return nil
	}
	ip, err := e.resolve(ts)
	if err != nil {
		return nil
	}
	return ip
}

// traceTarget runs a traceroute, stores it and reports route changes.
func (e *Engine) traceTarget(id, reason string) *trace.Result {
	e.mu.Lock()
	ts := e.targets[id]
	if ts == nil || e.tracing[id] {
		e.mu.Unlock()
		return nil
	}
	e.tracing[id] = true
	t := ts.T
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.tracing, id)
		e.mu.Unlock()
	}()
	ip := e.targetIP(t, ts)
	if ip == nil {
		return nil
	}
	r := trace.Run(ip, 30, 3, 1200*time.Millisecond)
	e.usage.Add("traces", float64(len(r.Hops)*3)*156)
	r.TargetID, r.TargetName, r.Reason = id, t.Name, reason
	key := e.netKey()
	prev := e.lastTrace(id)
	e.store.AddTrace(r.At, id, key, reason, r)
	if prev != nil && r.Reached && prev.Reached && len(prev.ASPath) > 0 && len(r.ASPath) > 0 &&
		strings.Join(prev.ASPath, ">") != strings.Join(r.ASPath, ">") {
		e.addEvent(store.Event{Level: "info", Kind: "route", Key: id, Layer: "region", Title: "Route to " + t.Name + " changed",
			Detail: "Was: " + strings.Join(prev.ASPath, " → ") + "\nNow: " + strings.Join(r.ASPath, " → ") +
				fmt.Sprintf("\nDestination latency %s → %s", fmtMs(lastAvg(prev)), fmtMs(lastAvg(&r)))})
		if lastAvg(&r) > lastAvg(prev)+20 {
			e.maybeNotify("route:"+id, "changes", "Route to "+t.Name+" changed", fmt.Sprintf("Latency %s → %s. New path: %s", fmtMs(lastAvg(prev)), fmtMs(lastAvg(&r)), strings.Join(r.ASPath, " → ")), "warn")
		}
	}
	return &r
}

func (e *Engine) lastTrace(id string) *trace.Result {
	raw, err := e.store.Traces(id, time.Now().AddDate(0, 0, -30), time.Now().Add(time.Minute), 1)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var r trace.Result
	if json.Unmarshal(raw[0], &r) != nil {
		return nil
	}
	return &r
}

// recentTraceHops returns (ip, asn) pairs seen on the last day's traceroutes.
func (e *Engine) recentTraceHops() [][2]string {
	raw, err := e.store.Traces("", time.Now().Add(-24*time.Hour), time.Now().Add(time.Minute), 50)
	if err != nil {
		return nil
	}
	var out [][2]string
	seen := map[string]bool{}
	for _, b := range raw {
		var r trace.Result
		if json.Unmarshal(b, &r) != nil {
			continue
		}
		for _, h := range r.Hops {
			if h.IP != "" && h.ASN != "" && !seen[h.IP] {
				seen[h.IP] = true
				out = append(out, [2]string{h.IP, h.ASN})
			}
		}
	}
	return out
}

func lastAvg(t *trace.Result) float64 {
	if t == nil || len(t.Hops) == 0 {
		return 0
	}
	return t.Hops[len(t.Hops)-1].Avg
}

// repTarget picks a representative target of a group: first enabled ICMP target.
func (e *Engine) repTarget(groupID string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	fallback := ""
	for _, id := range e.order {
		ts := e.targets[id]
		if ts.T.Group != groupID || !ts.T.Enabled {
			continue
		}
		if ts.T.Method == "icmp" && !strings.HasPrefix(id, "auto-gw") {
			return id
		}
		if fallback == "" && ts.T.Method != "dns" {
			fallback = id
		}
	}
	return fallback
}

func (e *Engine) scheduledTraces() {
	cfg := e.Config()
	for _, g := range cfg.Groups {
		if !g.Enabled || (g.Role != "region" && g.Role != "edge" && g.Role != "isp" && g.Role != "upstream") {
			continue
		}
		if id := e.repTarget(g.ID); id != "" {
			e.traceTarget(id, "scheduled")
		}
	}
}

func (e *Engine) anomalyTrace(groupID, why string, eventID int64) {
	if !e.Config().Checks.TraceOnIssue {
		return
	}
	id := e.repTarget(groupID)
	if id == "" {
		return
	}
	if r := e.traceTarget(id, "during issue: "+why); r != nil {
		r.ForEvent = eventID
		data, _ := json.Marshal(r)
		e.addEvent(store.Event{Level: "info", Kind: "trace", Key: id, Layer: "region", Title: "Traceroute to " + r.TargetName + " during the issue",
			Detail: r.Summary + "\nPath: " + strings.Join(r.ASPath, " → "), Data: data})
	}
}

// ---------- continuous per-hop tracking ----------

// mtrTargets are tracked continuously: the nearest edge and one international region.
func (e *Engine) mtrTargets() []string {
	var ids []string
	for _, g := range []string{"edge", "sea", "eu", "us"} {
		if id := e.repTarget(g); id != "" {
			ids = append(ids, id)
		}
		if len(ids) >= 2 {
			break
		}
	}
	return ids
}

func (e *Engine) mtrRound() {
	if e.speed.Running() {
		return
	}
	for _, id := range e.mtrTargets() {
		e.mu.Lock()
		m := e.mtrs[id]
		ts := e.targets[id]
		e.mu.Unlock()
		if ts == nil {
			continue
		}
		if m == nil {
			ip := e.targetIP(ts.T, ts)
			if ip == nil {
				continue
			}
			m = trace.NewMTR(ts.T.Name, ip, 30*time.Minute)
			e.mu.Lock()
			e.mtrs[id] = m
			e.mu.Unlock()
		}
		m.Round()
		e.usage.Add("traces", 15*156)
	}
}

// MTRSnapshots returns the per-hop view of every tracked path.
func (e *Engine) MTRSnapshots() map[string]trace.Snapshot {
	e.mu.RLock()
	ms := map[string]*trace.MTR{}
	for k, v := range e.mtrs {
		ms[k] = v
	}
	e.mu.RUnlock()
	out := map[string]trace.Snapshot{}
	for k, m := range ms {
		out[k] = m.Snapshot()
	}
	return out
}
