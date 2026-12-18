package main

// "Is it my network, or is the server down?" Two parts:
//   - removed servers: a name that no longer exists (while other names resolve)
//     is shown as "Name gone" and doesn't count against your network
//   - outside checks: Globalping tests a failing server from other networks in
//     your country and abroad, automatically (a few times a day) or on request

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/luvariox/network-warden/internal/outside"
	"github.com/luvariox/network-warden/internal/store"
)

const (
	outsideAfter     = 15 * time.Minute // failing this long before an automatic check
	outsideRecheck   = 6 * time.Hour    // per server
	outsideDailyAuto = 8                // automatic checks per day, all servers together
	nameGoneAfter    = 3                // "no such host" answers in a row
)

var outsideClient = &outside.Client{}

// outsideState is kept per target (guarded by Engine.mu).
type outsideState struct {
	failingSince time.Time
	nxCount      int
	result       *outside.Result
	explain      string
	running      bool
	manualAt     time.Time
}

type outsideView struct {
	Verdict outside.Verdict `json:"verdict"`
	At      int64           `json:"at"`
	Explain string          `json:"explain"`
	Probes  []outside.Probe `json:"probes"`
}

var outsideBudget struct {
	sync.Mutex
	day string
	n   int
}

// controlResolves tells whether DNS works at all right now, so a failed lookup
// during an outage isn't mistaken for a removed server. Cached for a minute.
var control struct {
	sync.Mutex
	at time.Time
	ok bool
}

func controlResolves() bool {
	control.Lock()
	defer control.Unlock()
	if time.Since(control.at) < time.Minute {
		return control.ok
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := net.DefaultResolver.LookupHost(ctx, "www.cloudflare.com")
	control.at, control.ok = time.Now(), err == nil
	return control.ok
}

// noteLookup records whether a probe failed because the name doesn't exist.
func (e *Engine) noteLookup(ts *TargetState, notFound, success bool) {
	if notFound && !controlResolves() {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case notFound:
		ts.out.nxCount++
	case success:
		ts.out.nxCount = 0
	}
}

// trackFailingLocked keeps the time a server started failing; a recovered
// server forgets its outside result.
func trackFailingLocked(ts *TargetState, now time.Time) {
	switch ts.status {
	case "down", "bad", "gone":
		if ts.out.failingSince.IsZero() {
			ts.out.failingSince = now
		}
	case "ok", "warn":
		ts.out.failingSince = time.Time{}
		ts.out.result, ts.out.explain = nil, ""
	}
}

// notOurFaultLocked: the server is known to be down for everyone (or removed),
// so it shouldn't make your network look bad.
func notOurFaultLocked(ts *TargetState) bool {
	if ts.status == "gone" {
		return true
	}
	r := ts.out.result
	return r != nil && (r.Verdict == outside.DownEverywhere || r.Verdict == outside.NameGone) &&
		(ts.status == "down" || ts.status == "bad")
}

func (ts *TargetState) outsideViewLocked() *outsideView {
	if ts.out.result == nil {
		return nil
	}
	return &outsideView{Verdict: ts.out.result.Verdict, At: ts.out.result.At, Explain: ts.out.explain, Probes: ts.out.result.Probes}
}

// autoOutsideChecks runs from housekeeping every minute.
func (e *Engine) autoOutsideChecks() {
	now := time.Now()
	e.mu.RLock()
	if e.diag.Level == "down" { // nothing works: outside checks can't help and couldn't run
		e.mu.RUnlock()
		return
	}
	var pick string
	for _, id := range e.order {
		ts := e.targets[id]
		if ts == nil || !ts.T.Enabled || ts.out.running || ts.out.failingSince.IsZero() || ts.status == "gone" {
			continue
		}
		if now.Sub(ts.out.failingSince) < outsideAfter {
			continue
		}
		if ts.out.result != nil && now.Sub(time.UnixMilli(ts.out.result.At)) < outsideRecheck {
			continue
		}
		pick = id
		break
	}
	e.mu.RUnlock()
	if pick == "" {
		return
	}
	outsideBudget.Lock()
	if d := now.Format("2006-01-02"); outsideBudget.day != d {
		outsideBudget.day, outsideBudget.n = d, 0
	}
	if outsideBudget.n >= outsideDailyAuto {
		outsideBudget.Unlock()
		return
	}
	outsideBudget.n++
	outsideBudget.Unlock()
	go e.runOutside(pick, true)
}

// runOutside checks one server from outside and stores the result.
func (e *Engine) runOutside(id string, auto bool) (*outsideView, error) {
	e.mu.Lock()
	ts := e.targets[id]
	if ts == nil {
		e.mu.Unlock()
		return nil, errUnknownTarget
	}
	if ts.out.running {
		e.mu.Unlock()
		return nil, errOutsideRunning
	}
	ts.out.running = true
	t, country, countryName := ts.T, e.net.Country, e.net.CountryNm
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		ts.out.running = false
		e.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	e.usage.Add("checks", 4<<10)
	res, err := outsideClient.Check(ctx, outside.Request{Method: t.Method, Host: t.Host, Port: t.Port, Country: country})
	if err != nil {
		log.Printf("outside check %s: %v", t.Name, err)
		return nil, err
	}
	explain := outside.Explain(res, countryName)
	e.mu.Lock()
	ts.out.result, ts.out.explain = &res, explain
	failing := ts.status == "down" || ts.status == "bad" || ts.status == "gone"
	v := ts.outsideViewLocked()
	e.mu.Unlock()
	if failing {
		data, _ := json.Marshal(res)
		how := "On request"
		if auto {
			how = "Automatically"
		}
		e.addEvent(store.Event{Level: "info", Kind: "outside", Layer: "other", Title: "Checked from outside: " + t.Name,
			Detail: explain + "\n" + how + " tested from " + probeSummary(res) + " (Globalping).", Data: data})
	}
	return v, nil
}

func probeSummary(r outside.Result) string {
	seen := map[string]int{}
	var order []string
	for _, p := range r.Probes {
		if seen[p.Country] == 0 {
			order = append(order, p.Country)
		}
		seen[p.Country]++
	}
	s := ""
	for i, c := range order {
		if i > 0 {
			s += ", "
		}
		s += c
		if seen[c] > 1 {
			s += " ×" + strconv.Itoa(seen[c])
		}
	}
	return s
}

type apiErr string

func (e apiErr) Error() string { return string(e) }

const (
	errUnknownTarget  = apiErr("unknown server")
	errOutsideRunning = apiErr("an outside check for this server is already running")
)

func (e *Engine) registerOutsideRoutes(post func(string, http.HandlerFunc)) {
	post("/api/servers/outside", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		e.mu.Lock()
		ts := e.targets[req.ID]
		if ts == nil {
			e.mu.Unlock()
			jsonErr(w, 404, errUnknownTarget.Error())
			return
		}
		if time.Since(ts.out.manualAt) < time.Minute {
			e.mu.Unlock()
			jsonErr(w, 429, "This server was just checked. Try again in a minute.")
			return
		}
		ts.out.manualAt = time.Now()
		e.mu.Unlock()
		v, err := e.runOutside(req.ID, false)
		if err != nil {
			code := 502
			if err == outside.ErrBusy {
				code = 429
			}
			jsonErr(w, code, err.Error())
			return
		}
		writeJSON(w, v)
	})
}
