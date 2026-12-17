package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/luvariox/network-warden/internal/store"
)

// LayerStatus summarises one group of targets.
type LayerStatus struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Role    string  `json:"role"`
	Level   string  `json:"level"` // ok | warn | bad | down | unknown | off
	Summary string  `json:"summary"`
	Avg     float64 `json:"avg"`
	Loss    float64 `json:"loss"`
	Jitter  float64 `json:"jitter"`
	Count   int     `json:"count"`
	Bad     int     `json:"bad"`
}

// Diagnosis is the plain-language verdict shown at the top of the dashboard.
type Diagnosis struct {
	Level    string        `json:"level"`
	Headline string        `json:"headline"`
	Detail   string        `json:"detail"`
	Where    string        `json:"where"` // pc | wifi | router | isp | upstream | international | app | none
	Also     []string      `json:"also"`
	Layers   []LayerStatus `json:"layers"`
	Link     LayerStatus   `json:"link"`
	Boosted  bool          `json:"boosted"`
}

func rank(l string) int {
	switch l {
	case "warn":
		return 1
	case "bad":
		return 2
	case "down":
		return 3
	}
	return 0
}

func worse(a, b string) string {
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func (e *Engine) layerLocked(g Group) LayerStatus {
	ls := LayerStatus{ID: g.ID, Name: g.Name, Role: g.Role, Level: "unknown"}
	if !g.Enabled {
		ls.Level = "off"
		return ls
	}
	var down, bad, warn, n int
	var sumAvg, sumLoss, sumJit float64
	var avgN int
	var badNames []string
	for _, id := range e.order {
		ts := e.targets[id]
		if ts == nil || ts.T.Group != g.ID || !ts.T.Enabled || ts.status == "" || ts.status == "unknown" {
			continue
		}
		n++
		switch ts.status {
		case "down":
			down++
			badNames = append(badNames, ts.T.Name+" unreachable")
		case "bad":
			bad++
			badNames = append(badNames, ts.T.Name+" "+describeStats(ts))
		case "warn":
			warn++
			badNames = append(badNames, ts.T.Name+" "+describeStats(ts))
		}
		sumLoss += ts.stats.Loss
		if ts.stats.Avg > 0 {
			sumAvg += ts.stats.Avg
			sumJit += ts.stats.Jitter
			avgN++
		}
	}
	ls.Count, ls.Bad = n, down+bad+warn
	if n == 0 {
		return ls
	}
	ls.Loss = sumLoss / float64(n)
	if avgN > 0 {
		ls.Avg = sumAvg / float64(avgN)
		ls.Jitter = sumJit / float64(avgN)
	}
	ls.Level = LayerLevel(n, down, bad, warn)
	if len(badNames) > 0 {
		if ls.Level == "ok" {
			ls.Summary = fmt.Sprintf("%d of %d degraded (likely that server's own issue): %s", len(badNames), n, strings.Join(badNames, "; "))
		} else {
			ls.Summary = strings.Join(badNames, "; ")
		}
	} else {
		ls.Summary = fmt.Sprintf("%d of %d healthy", n, n)
	}
	return ls
}

// LayerLevel decides a group's level from its targets: one bad server out of many
// is that server's problem, not the network's.
func LayerLevel(n, down, bad, warn int) string {
	if n == 0 {
		return "unknown"
	}
	fBad := float64(down+bad) / float64(n)
	fAny := float64(down+bad+warn) / float64(n)
	switch {
	case down == n:
		return "down"
	case fBad >= 0.5:
		return "bad"
	case fAny >= 0.5:
		return "warn"
	}
	return "ok"
}

func describeStats(ts *TargetState) string {
	s := ts.stats
	var p []string
	if s.Loss > 0 {
		p = append(p, fmt.Sprintf("loss %.0f%%", s.Loss))
	}
	if s.Avg > 0 {
		x := fmt.Sprintf("%.0f ms", s.Avg)
		if ts.baseline > 0 && s.Avg > ts.baseline*1.3+5 {
			x += fmt.Sprintf(" (normal %.0f)", ts.baseline)
		}
		p = append(p, x)
	}
	if ts.T.Method == "icmp" && s.Jitter >= 10 {
		p = append(p, fmt.Sprintf("jitter %.0f ms", s.Jitter))
	}
	if len(p) == 0 && ts.detail != "" {
		return "(" + ts.detail + ")"
	}
	return "(" + strings.Join(p, ", ") + ")"
}

func (e *Engine) linkLayerLocked() LayerStatus {
	a := e.adapter
	ls := LayerStatus{ID: "link", Name: "This PC's connection", Role: "link", Level: "unknown"}
	if !e.cfg.Checks.Adapter {
		ls.Level = "off"
		return ls
	}
	if !a.Found {
		ls.Level, ls.Summary = "down", "No active network adapter with a route to the internet."
		return ls
	}
	if !a.Up {
		ls.Level, ls.Summary = "down", a.Name+" is disconnected (cable unplugged, Wi-Fi off, or router off)."
		return ls
	}
	ls.Level = "ok"
	label := a.Kind
	if a.Name != "" && !strings.EqualFold(a.Name, a.Kind) {
		label += " (" + a.Name + ")"
	}
	ls.Summary = fmt.Sprintf("%s at %.0f Mbps", label, a.LinkMbps)
	if a.Kind == "Wi-Fi" && e.wifi.Connected {
		if e.wifi.SSID != "" {
			ls.Summary = fmt.Sprintf("Wi-Fi \"%s\"", e.wifi.SSID)
		} else {
			ls.Summary = "Wi-Fi"
		}
		if e.wifi.SignalPct > 0 {
			ls.Summary += fmt.Sprintf(", signal %d%%", e.wifi.SignalPct)
		}
		if e.wifi.BandGHz > 0 {
			ls.Summary += fmt.Sprintf(", %.1f GHz ch %d", e.wifi.BandGHz, e.wifi.Channel)
		}
		if e.wifi.SignalPct > 0 && e.wifi.SignalPct < 30 {
			ls.Level = "warn"
			ls.Summary += " — weak signal"
		}
	}
	if a.Kind == "Ethernet" && a.LinkMbps > 0 && a.LinkMbps < 1000 {
		ls.Summary += " — not gigabit; check the cable (Cat5e/Cat6) and port if your plan is above 100 Mbps"
		if a.LinkMbps <= 100 {
			ls.Level = "warn"
		}
	}
	if a.ErrPerMin >= 1 {
		ls.Level = worse(ls.Level, "warn")
		ls.Summary += fmt.Sprintf(" — %.0f adapter errors/min (damaged cable or port)", a.ErrPerMin)
	}
	if a.VPN {
		ls.Summary += " — traffic goes through a VPN/tunnel"
	}
	return ls
}

func (e *Engine) diagnoseLocked() Diagnosis {
	d := Diagnosis{Level: "ok", Where: "none", Boosted: time.Now().Before(e.boostUntil)}
	d.Link = e.linkLayerLocked()
	var regions, services, games []LayerStatus
	for _, g := range e.cfg.Groups {
		ls := e.layerLocked(g)
		d.Layers = append(d.Layers, ls)
		switch g.Role {
		case "region", "cloud":
			regions = append(regions, ls)
		case "service":
			services = append(services, ls)
		case "game":
			games = append(games, ls)
		}
	}
	role := func(rs ...string) LayerStatus {
		out := LayerStatus{Level: "unknown"}
		for _, l := range d.Layers {
			for _, r := range rs {
				if l.Role == r && l.Level != "off" && l.Level != "unknown" && (out.ID == "" || rank(l.Level) > rank(out.Level)) {
					out = l
				}
			}
		}
		return out
	}
	lan, isp, up, edge, dns, web := role("lan"), role("isp", "domestic"), role("upstream"), role("edge"), role("dns"), role("web")
	gwTerm := e.net.Glossary.GatewayShort
	if gwTerm == "" {
		gwTerm = "upstream"
	}
	set := func(level, where, head, detail string) {
		if d.Headline == "" {
			d.Level, d.Where, d.Headline, d.Detail = level, where, head, detail
		} else if level != "ok" {
			d.Also = append(d.Also, head)
			if rank(level) > rank(d.Level) {
				d.Level = level
			}
		}
	}
	if e.paused {
		d.Level, d.Headline, d.Detail = "unknown", "Monitoring paused", "Resume from the tray icon or the dashboard."
		return d
	}
	ispName := e.net.ISP
	if ispName == "" {
		ispName = "your ISP"
	}
	wifiWeak := e.adapter.Kind == "Wi-Fi" && e.wifi.SignalPct > 0 && e.wifi.SignalPct < 40
	switch {
	case e.net.Captive == "detected":
		set("bad", "router", "This network needs you to sign in", e.net.CaptiveNt)
	case d.Link.Level == "down":
		set("down", "pc", "Not connected", d.Link.Summary)
	case lan.Level == "down":
		set("down", "router", "Router not responding", fmt.Sprintf("This PC can't reach the router (%s). Check the cable or Wi-Fi, and the router's power and lights.", orDash(e.adapter.Gateway)))
	case rank(lan.Level) >= 1 && wifiWeak:
		set(lan.Level, "wifi", "Weak Wi-Fi is causing lag and loss", fmt.Sprintf("Even the router answers badly (%s) and the Wi-Fi signal is %d%%. Move closer, use 5 GHz, or use a cable — this isn't your ISP's fault.", lan.Summary, e.wifi.SignalPct))
	case rank(lan.Level) >= 1:
		set(lan.Level, "router", "Problem between this PC and the router", "The router itself answers slowly or drops packets: "+lan.Summary+". Causes: Wi-Fi interference, a bad cable or port, an overloaded router, or heavy traffic on your network.")
	case edge.Level == "down" && (isp.Level == "down" || isp.Level == "unknown"):
		set("down", "isp", "Internet outage — "+ispName+" connection down", "Your router works, but nothing beyond it answers. The link to "+ispName+" is down. Check the router's WAN/PON/LOS light, then call your ISP.")
	case edge.Level == "down":
		set("bad", "upstream", ispName+"'s international link is down", "Servers inside the country answer, but the wider internet doesn't — "+ispName+"'s "+gwTerm+" link is having trouble.")
	case rank(isp.Level) >= 1 && rank(edge.Level) >= 1:
		set(worse(isp.Level, edge.Level), "isp", ispName+"'s network is degraded", "Both "+ispName+"'s own network and the nearest internet edges show trouble: "+isp.Summary+". This is on the ISP's side (congestion or a fault).")
	case rank(up.Level) >= 1 && rank(edge.Level) >= 1:
		set(worse(up.Level, edge.Level), "upstream", "International gateway problem ("+gwTerm+")", "Your ISP's own network is fine but its "+gwTerm+" link shows trouble: "+up.Summary+".")
	case rank(edge.Level) >= 1:
		set(edge.Level, "upstream", "Upstream / CDN edges degraded", "The nearest Cloudflare/Google edges show trouble: "+edge.Summary+". "+ispName+"'s local network looks fine — likely upstream or peering congestion.")
	case rank(isp.Level) >= 1:
		set("warn", "isp", "Some in-country servers degraded", isp.Summary)
	}
	if rank(dns.Level) >= 1 {
		set(dns.Level, "isp", "DNS problem — websites may fail or load slowly", "DNS resolvers: "+dns.Summary+". If only 'Your DNS' is bad, switch your router/PC DNS to 1.1.1.1 or 8.8.8.8.")
	}
	if rank(web.Level) >= 1 {
		set(web.Level, "isp", "Websites slow or failing", "HTTPS checks: "+web.Summary+". If ping is fine but these fail, suspect filtering, a login page, a proxy or TLS interception.")
	}
	var badRegions, det []string
	worst := "ok"
	for _, r := range regions {
		if rank(r.Level) >= 1 {
			badRegions = append(badRegions, r.Name)
			det = append(det, r.Name+": "+r.Summary)
			worst = worse(worst, r.Level)
		}
	}
	if len(badRegions) > 0 {
		if worst == "down" {
			worst = "bad"
		}
		set(worst, "international", "International route problem: "+strings.Join(badRegions, ", "),
			"Local internet is fine but traffic to these regions is degraded — a routing, "+gwTerm+" or undersea-cable path issue. "+strings.Join(det, " | ")+". See Routes for where it starts.")
	}
	// apps: a single app failing matters (e.g. only Discord voice is broken)
	for _, a := range e.apps {
		if a.Status == "fail" || a.Status == "blocked" {
			set("warn", "app", a.Headline, a.Detail)
		}
	}
	var badSvc []string
	for _, s := range append(services, games...) {
		for _, id := range e.order {
			ts := e.targets[id]
			if ts != nil && ts.T.Group == s.ID && ts.T.Enabled && (ts.status == "down" || ts.status == "bad") {
				badSvc = append(badSvc, ts.T.Name+" "+describeStats(ts))
			}
		}
	}
	if len(badSvc) > 0 {
		set("warn", "app", "Some services or game servers degraded", strings.Join(badSvc, "; "))
	}
	if a := e.adapter; a.RxMbps+a.TxMbps > 20 && (rank(lan.Level) >= 1 || rank(edge.Level) >= 1) {
		d.Also = append(d.Also, fmt.Sprintf("This PC is moving %.0f↓ / %.0f↑ Mbps right now — its own downloads/uploads may be causing the lag (bufferbloat).", a.RxMbps, a.TxMbps))
	}
	if d.Link.Level == "warn" {
		d.Also = append(d.Also, d.Link.Summary)
	}
	if e.checks.WiFiCrowding != "" && rank(lan.Level) >= 1 {
		d.Also = append(d.Also, e.checks.WiFiCrowding)
	}
	if d.Headline == "" {
		if lan.Level == "unknown" && edge.Level == "unknown" {
			d.Level, d.Headline, d.Detail = "unknown", "Starting up…", "Collecting the first measurements."
		} else {
			d.Level, d.Headline = "ok", "All good"
			d.Detail = fmt.Sprintf("Router %s, %s %s, nearest edge %s.", fmtMs(lan.Avg), ispName, fmtMs(isp.Avg), fmtMs(edge.Avg))
		}
	}
	return d
}

func fmtMs(v float64) string {
	if v <= 0 {
		return "–"
	}
	if v < 10 {
		return fmt.Sprintf("%.1f ms", v)
	}
	return fmt.Sprintf("%.0f ms", v)
}

// ---------- issue tracking ----------

type issueState struct {
	active       bool
	pendingSince time.Time
	okSince      time.Time
	startedAt    time.Time
	level        string
	title        string
	detail       string
	notified     bool
	eventID      int64
}

func categoryFor(role string) string {
	switch role {
	case "link", "lan", "wifi":
		return "local"
	case "isp", "domestic", "upstream", "edge", "dns", "web":
		return "isp"
	case "region", "cloud":
		return "regions"
	case "service", "app":
		return "apps"
	case "game":
		return "games"
	case "outage":
		return "outage"
	}
	return "changes"
}

func layerFor(role string) string {
	switch role {
	case "outage":
		return "isp"
	case "domestic", "upstream":
		return "isp"
	case "cloud":
		return "region"
	case "service":
		return "app"
	}
	return role
}

var upstreamOrder = map[string]int{"outage": 0, "link": 1, "lan": 2, "isp": 3, "domestic": 3, "edge": 3, "upstream": 4, "dns": 4, "web": 4, "region": 5, "cloud": 5, "service": 6, "game": 6}

func (e *Engine) evaluate() {
	e.mu.Lock()
	d := e.diagnoseLocked()
	th := e.cfg.Thresholds
	paused := e.paused
	speedRunning := e.speed.Affecting(time.Duration(th.WindowSec+10) * time.Second)
	if speedRunning && d.Level != "ok" && d.Level != "unknown" {
		d.Detail = "(Measurements are temporarily affected by the speed test, which loads the line on purpose — alerts are held.) " + d.Detail
		if d.Level == "down" {
			d.Level = "bad"
		}
	}
	e.diag = d
	type cand struct{ key, role, level, title, detail, group string }
	var cands []cand
	if !paused {
		linkLevel := d.Link.Level
		if linkLevel == "down" {
			linkLevel = "ok" // a dead link is reported as the outage itself
		}
		cands = append(cands, cand{"link", "link", linkLevel, "Connection problem on this PC", d.Link.Summary, ""})
		outage := "ok"
		if d.Level == "down" {
			outage = "down"
		}
		cands = append(cands, cand{"outage", "outage", outage, d.Headline, d.Detail, ""})
		for _, l := range d.Layers {
			if l.Level == "off" {
				continue
			}
			title := l.Name + ": "
			switch l.Level {
			case "down":
				title += "unreachable"
			case "bad":
				title += "serious latency / packet loss"
			default:
				title += "degraded"
			}
			cands = append(cands, cand{"layer:" + l.ID, l.Role, l.Level, title, l.Summary, l.ID})
		}
	}
	now := time.Now()
	type fire struct {
		raise                           bool
		key, role, level, title, detail string
		dur                             time.Duration
		notify                          bool
		group                           string
		is                              *issueState
	}
	var fires []fire
	activeUpstream := func(role string) bool {
		my := upstreamOrder[role]
		for k, is := range e.issues {
			if !is.active {
				continue
			}
			rr := "outage"
			switch {
			case k == "link":
				rr = "link"
			case k != "outage":
				if g := e.cfg.group(strings.TrimPrefix(k, "layer:")); g != nil {
					rr = g.Role
				}
			}
			if upstreamOrder[rr] < my {
				return true
			}
		}
		return false
	}
	seen := map[string]bool{}
	for _, c := range cands {
		seen[c.key] = true
		is := e.issues[c.key]
		if is == nil {
			is = &issueState{}
			e.issues[c.key] = is
		}
		if rank(c.level) >= 1 {
			is.okSince = time.Time{}
			if is.pendingSince.IsZero() {
				is.pendingSince = now
			}
			persist := time.Duration(th.PersistSec) * time.Second
			if c.role == "outage" || c.role == "link" {
				persist = 5 * time.Second
			}
			if !is.active && now.Sub(is.pendingSince) >= persist && !speedRunning {
				is.active, is.startedAt, is.level, is.title, is.detail = true, is.pendingSince, c.level, c.title, c.detail
				suppressed := activeUpstream(c.role)
				is.notified = !suppressed
				fires = append(fires, fire{raise: true, key: c.key, role: c.role, level: c.level, title: c.title, detail: c.detail, notify: !suppressed, group: c.group, is: is})
			} else if is.active && rank(c.level) > rank(is.level) {
				is.level, is.title, is.detail = c.level, c.title, c.detail
			}
		} else {
			is.pendingSince = time.Time{}
			if is.active {
				if is.okSince.IsZero() {
					is.okSince = now
				}
				if now.Sub(is.okSince) >= time.Duration(th.ClearSec)*time.Second {
					is.active = false
					fires = append(fires, fire{key: c.key, role: c.role, level: "ok", title: is.title, dur: is.okSince.Sub(is.startedAt), notify: is.notified})
				}
			}
		}
	}
	for k, is := range e.issues {
		if !seen[k] && is.active && !paused {
			is.active = false
		}
	}
	level, tip := d.Level, d.Headline
	e.mu.Unlock()

	for _, f := range fires {
		cat := categoryFor(f.role)
		if f.raise {
			lvl := f.level
			if lvl == "down" {
				lvl = "bad"
			}
			kind := "issue"
			if f.role == "outage" {
				kind = "outage"
			}
			ev := e.addEvent(store.Event{Level: lvl, Kind: kind, Key: f.key, Layer: layerFor(f.role), Title: f.title, Detail: f.detail})
			e.mu.Lock()
			f.is.eventID = ev.ID
			e.mu.Unlock()
			if f.notify {
				e.maybeNotify(f.key, cat, f.title, f.detail, lvl)
			}
			if f.role != "service" {
				e.boost(f.title)
			}
			if f.group != "" && (f.role == "region" || f.role == "edge" || f.role == "isp" || f.role == "upstream" || f.role == "game" || f.role == "cloud") {
				go e.anomalyTrace(f.group, f.title)
			}
		} else {
			kind, title := "recovered", "Recovered: "+f.title
			if f.role == "outage" {
				kind, title = "outage-end", "Internet is back"
				e.alerts.Kick()
			}
			e.addEvent(store.Event{Level: "ok", Kind: kind, Key: f.key, Layer: layerFor(f.role), Title: title, Detail: "Lasted " + humanDur(f.dur), DurMs: f.dur.Milliseconds()})
			if f.notify && e.Config().Notify.OnRecovery {
				e.maybeNotify(f.key+":ok", cat, title, "Lasted "+humanDur(f.dur), "ok")
			}
		}
	}
	e.onState(level, trayTip(tip, d))
}

func trayTip(head string, d Diagnosis) string {
	s := "Network Warden — " + head
	for _, l := range d.Layers {
		if (l.Role == "lan" || l.Role == "edge") && l.Avg > 0 {
			s += fmt.Sprintf("\n%s %s, loss %.0f%%", strings.Split(l.Name, " (")[0], fmtMs(l.Avg), l.Loss)
		}
	}
	if len([]rune(s)) > 127 {
		s = string([]rune(s)[:127])
	}
	return s
}

func humanDur(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm %ds", int(d.Minutes()), int(d.Seconds())%60)
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
}
