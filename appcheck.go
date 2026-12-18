package main

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/luvariox/network-warden/internal/probe"
	"github.com/luvariox/network-warden/internal/store"
)

// AppState is the latest result for one app.
type AppState struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Category string            `json:"category"`
	Status   string            `json:"status"` // ok | slow | fail | blocked | outage (the service itself is down)
	Headline string            `json:"headline"`
	Detail   string            `json:"detail"`
	Results  []probe.AppResult `json:"results"`
	Status3P *probe.StatusPage `json:"statusPage,omitempty"`
	At       int64             `json:"at"`
	Since    int64             `json:"since,omitempty"` // when the current status started
	fails    int               // consecutive failing runs
	reported bool
}

// appInterval runs app checks more often while any of them fails.
func (e *Engine) appInterval(normal time.Duration) time.Duration {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, a := range e.apps {
		if a.Status == "fail" || a.Status == "blocked" {
			if normal > time.Minute {
				return time.Minute
			}
		}
	}
	return normal
}

// AppVerdict combines step results into one status and a plain explanation.
func AppVerdict(name string, checks []probe.AppCheck, res []probe.AppResult, sp *probe.StatusPage) (status, headline, detail string) {
	crit := map[string]bool{}
	for _, c := range checks {
		crit[c.ID] = c.Critical
	}
	var failed, blocked, slow []string
	okCount := 0
	for _, r := range res {
		switch r.Status {
		case probe.StatusOK:
			okCount++
		case probe.StatusSlow:
			slow = append(slow, r.Name+": "+r.Detail)
			okCount++
		case probe.StatusBlocked:
			blocked = append(blocked, r.Name+": "+r.Detail)
		default:
			if crit[r.CheckID] {
				failed = append(failed, r.Name+": "+r.Detail)
			} else {
				slow = append(slow, r.Name+": "+r.Detail)
			}
		}
	}
	serviceDown := sp != nil && (sp.Indicator == "major" || sp.Indicator == "critical" || (sp.Indicator == "minor" && sp.Incident != ""))
	switch {
	case len(blocked) > 0:
		status = "blocked"
		headline = name + " looks blocked or filtered on this network"
		detail = strings.Join(blocked, " | ")
	case len(failed) > 0 && serviceDown:
		status = "outage"
		headline = name + " is having an outage (not your internet)"
		detail = sp.Description
		if sp.Incident != "" {
			detail += ": " + sp.Incident
		}
		if len(sp.Degraded) > 0 {
			detail += ". Affected: " + strings.Join(sp.Degraded, ", ")
		}
	case len(failed) > 0:
		status = "fail"
		parts := make([]string, 0, len(failed))
		for _, f := range failed {
			parts = append(parts, strings.SplitN(f, ":", 2)[0])
		}
		headline = name + ": " + strings.ToLower(strings.Join(parts, ", ")) + " not working"
		detail = strings.Join(failed, " | ")
		if okCount > 0 {
			detail += ". Other parts of " + name + " work, so this is a partial problem — typical of a blocked or overloaded server range."
		}
	case len(slow) > 0:
		status = "slow"
		headline = name + " is slow"
		detail = strings.Join(slow, " | ")
	default:
		status = "ok"
		headline = name + " works"
	}
	if serviceDown && status == "ok" {
		detail = "Works from here, but " + name + " reports: " + sp.Description
	}
	return
}

func (e *Engine) runAppChecks() {
	cfg := e.Config()
	var list []App
	for _, a := range appCatalogue() {
		if cfg.Apps[a.ID] {
			list = append(list, a)
		}
	}
	type out struct {
		app App
		res []probe.AppResult
	}
	results := make(chan out, len(list))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, a := range list {
		wg.Add(1)
		go func(a App) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var rs []probe.AppResult
			for _, c := range a.Checks {
				rs = append(rs, probe.RunAppCheck(c, 5*time.Second))
			}
			results <- out{a, rs}
		}(a)
	}
	wg.Wait()
	close(results)
	now := time.Now().UnixMilli()
	for r := range results {
		e.usage.Add("apps", float64(len(r.res))*6000)
		e.mu.Lock()
		var sp *probe.StatusPage
		if r.app.StatusPage != "" {
			if p, ok := e.statusPgs[r.app.ID]; ok {
				sp = &p
			}
		}
		status, head, detail := AppVerdict(r.app.Name, r.app.Checks, r.res, sp)
		st := e.apps[r.app.ID]
		if st == nil {
			st = &AppState{ID: r.app.ID, Name: r.app.Name, Category: r.app.Category, Since: now}
			e.apps[r.app.ID] = st
		}
		prevStatus := st.Status
		if prevStatus != status {
			st.Since = now
		}
		st.Status, st.Headline, st.Detail, st.Results, st.Status3P, st.At = status, head, detail, r.res, sp, now
		bad := status == "fail" || status == "blocked" || status == "outage"
		if bad {
			st.fails++
		} else {
			st.fails = 0
		}
		// report after two failing runs in a row (one failure can be a blip)
		raise := bad && st.fails == 2 && !st.reported
		recovered := !bad && st.reported
		if raise {
			st.reported = true
		}
		if recovered {
			st.reported = false
		}
		e.mu.Unlock()
		if raise {
			lvl := "warn"
			if status == "blocked" {
				lvl = "bad"
			}
			evid := appEvidence(r.app.Checks, r.res)
			ev := e.addEvent(store.Event{Level: lvl, Kind: "app", Key: "app:" + r.app.ID, Layer: "app", Title: head, Detail: detail, Data: evid.data()})
			if ip, name := evid.firstFailedIP(); ip != nil {
				go e.traceForEvent(ev.ID, "app:"+r.app.ID, ip, r.app.Name+" — "+name, head)
			}
			e.maybeNotify("app:"+r.app.ID, "apps", head, detail, lvl)
			if status != "outage" {
				e.boost(head)
			}
		}
		if recovered {
			msg := fmt.Sprintf("%s works again", r.app.Name)
			e.addEvent(store.Event{Level: "ok", Kind: "app", Key: "app:" + r.app.ID, Layer: "app", Title: msg})
			if e.Config().Notify.OnRecovery {
				e.maybeNotify("app:"+r.app.ID+":ok", "apps", msg, "", "ok")
			}
		}
	}
}

func (e *Engine) refreshStatusPages() {
	cfg := e.Config()
	for _, a := range appCatalogue() {
		if a.StatusPage == "" || !cfg.Apps[a.ID] {
			continue
		}
		sp, err := probe.FetchStatusPage(a.StatusPage, 10*time.Second)
		e.usage.Add("apps", 15000)
		if err != nil {
			continue
		}
		e.mu.Lock()
		prev, had := e.statusPgs[a.ID]
		e.statusPgs[a.ID] = sp
		e.mu.Unlock()
		if had && prev.Indicator != sp.Indicator && (sp.Indicator == "major" || sp.Indicator == "critical") {
			e.addEvent(store.Event{Level: "warn", Kind: "app", Key: "status:" + a.ID, Layer: "app", Title: a.Name + " reports an outage", Detail: sp.Description + " " + sp.Incident})
			e.maybeNotify("status:"+a.ID, "apps", a.Name+" reports an outage", sp.Description+" "+sp.Incident, "warn")
		}
	}
}
