package main

// "Your plan vs reality" in reports, and a ready-to-send message for the ISP.

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"github.com/luvariox/network-warden/internal/speed"
	"github.com/luvariox/network-warden/internal/store"
)

// PlanRow is one promise compared with what was measured. Verdict is "met",
// "short" (below the promise), "fail" (below a guaranteed minimum) or "" when
// nothing was promised or nothing measured.
type PlanRow struct {
	What     string `json:"what"`
	Promised string `json:"promised"`
	Measured string `json:"measured"`
	Verdict  string `json:"verdict"`
	Note     string `json:"note,omitempty"`
}

// PlanCheck is the report section.
type PlanCheck struct {
	Plan    ISPPlan   `json:"plan"`
	Known   bool      `json:"known"` // the user entered at least one detail
	Rows    []PlanRow `json:"rows"`
	Tests   int       `json:"tests"`
	Message string    `json:"message"` // complaint draft (empty when everything was met)
	Subject string    `json:"subject"`
}

// planMeasure is what the speed tests and history show for a period.
type planMeasure struct {
	tests                       int
	down, up, lowest            float64 // medians and the slowest test
	belowFloor                  int     // tests under the contention floor
	routes                      map[string][]float64
	routeNote                   map[string]string
	uptime                      float64
	ipv4Shared                  string // yes | possible | no | ""
	ipv6Changes                 int
	ipv6Seen                    bool // an IPv6 prefix was seen on this network
	eveningLat, restLat, evLoss float64
}

func (e *Engine) measurePlan(o ReportOptions, s Summary, floor float64) planMeasure {
	m := planMeasure{routes: map[string][]float64{}, routeNote: map[string]string{}, uptime: s.UptimePct,
		eveningLat: s.EveningLatMs, restLat: s.RestLatMs, evLoss: s.EveningLoss}
	raw, _ := e.store.SpeedTests(o.From, o.To, 1000)
	var downs, ups []float64
	for _, b := range raw {
		var r speed.Result
		if json.Unmarshal(b, &r) != nil || r.Error != "" || r.DownMbps <= 0 || (o.Network != "" && r.Network != o.Network) {
			continue
		}
		downs, ups = append(downs, r.DownMbps), append(ups, r.UpMbps)
		if floor > 0 && r.DownMbps < floor {
			m.belowFloor++
		}
		for _, rt := range r.Routes {
			m.routes[rt.Route] = append(m.routes[rt.Route], rt.Mbps)
			if rt.Note != "" {
				m.routeNote[rt.Route] = rt.Note
			}
		}
	}
	m.tests = len(downs)
	m.down, m.up = speed.Median(downs), speed.Median(ups)
	if len(downs) > 0 {
		m.lowest = downs[0]
		for _, d := range downs {
			m.lowest = math.Min(m.lowest, d)
		}
	}
	e.mu.RLock()
	if o.Network == "" || o.Network == e.net.Key {
		m.ipv4Shared = e.net.NAT.CGNAT
	}
	e.mu.RUnlock()
	key := o.Network
	if key == "" {
		key = e.netKey()
	}
	m.ipv6Seen = e.store.GetMeta("ipv6_prefix:"+key) != ""
	evs, _ := e.store.Events(store.EventFilter{From: o.From, To: o.To, Kinds: []string{"change"}, Network: o.Network, Limit: 2000})
	for _, ev := range evs {
		if ev.Title == "IPv6 prefix changed" {
			m.ipv6Changes++
		}
	}
	return m
}

func mbpsText(v float64) string {
	if v <= 0 {
		return "–"
	}
	if v < 10 {
		return fmt.Sprintf("%.1f Mbps", v)
	}
	return fmt.Sprintf("%.0f Mbps", v)
}

// compareSpeed: met at 80% or more of the promise (normal protocol overhead and
// busy hours), "fail" below the guaranteed floor, otherwise "short".
func compareSpeed(promised, measured, floor float64) string {
	switch {
	case promised <= 0 || measured <= 0:
		return ""
	case measured >= promised*0.8:
		return "met"
	case floor > 0 && measured < floor:
		return "fail"
	}
	return "short"
}

// buildPlanCheck compares the plan with measurements. It works with any subset
// of plan details; unknown promises just show the measured value.
func buildPlanCheck(p ISPPlan, m planMeasure) PlanCheck {
	pc := PlanCheck{Plan: p, Tests: m.tests}
	pc.Known = p != (ISPPlan{})
	floor := p.FloorMbps()
	add := func(r PlanRow) { pc.Rows = append(pc.Rows, r) }

	promisedText := func(v float64) string {
		if v <= 0 {
			return "not entered"
		}
		return mbpsText(v)
	}
	add(PlanRow{What: "Download speed (median)", Promised: promisedText(p.DownMbps), Measured: mbpsText(m.down),
		Verdict: compareSpeed(p.DownMbps, m.down, floor)})
	if floor > 0 {
		r := PlanRow{What: fmt.Sprintf("Guaranteed minimum (1:%d sharing)", p.Contention), Promised: mbpsText(floor)}
		if m.tests > 0 {
			r.Measured = "slowest test " + mbpsText(m.lowest)
			r.Verdict = "met"
			if m.belowFloor > 0 {
				r.Verdict = "fail"
				r.Note = fmt.Sprintf("%d of %d tests were below the guaranteed minimum", m.belowFloor, m.tests)
			}
		} else {
			r.Measured = "–"
		}
		add(r)
	}
	add(PlanRow{What: "Upload speed (median)", Promised: promisedText(p.UpMbps), Measured: mbpsText(m.up),
		Verdict: compareSpeed(p.UpMbps, m.up, 0)})
	route := func(what, key string, promised float64) {
		v := speed.Median(m.routes[key])
		if v <= 0 && promised <= 0 {
			return
		}
		add(PlanRow{What: what, Promised: promisedText(promised), Measured: mbpsText(v),
			Verdict: compareSpeed(promised, v, 0), Note: m.routeNote[key]})
	}
	route("Inside your ISP", "isp", p.LocalMbps)
	route("Local exchange (other networks in your country)", "exchange", p.LocalMbps)
	route("Caches (YouTube, Google downloads)", "cache", p.CacheMbps)
	route("International", "intl", 0)
	if p.UptimePct > 0 || m.uptime > 0 {
		r := PlanRow{What: "Uptime", Promised: "not entered", Measured: "–"}
		if p.UptimePct > 0 {
			r.Promised = fmt.Sprintf("%g%%", p.UptimePct)
		}
		if m.uptime > 0 {
			r.Measured = fmt.Sprintf("%.2f%%", m.uptime)
			if p.UptimePct > 0 {
				r.Verdict = "met"
				if m.uptime < p.UptimePct {
					r.Verdict = "short"
				}
			}
		}
		add(r)
	}
	if p.IPv4 != "" || m.ipv4Shared != "" {
		r := PlanRow{What: "Public IPv4 address", Promised: map[string]string{"public": "own public address", "shared": "shared (CGNAT)", "": "not entered"}[p.IPv4]}
		switch m.ipv4Shared {
		case "yes":
			r.Measured = "shared (behind CGNAT)"
		case "possible":
			r.Measured = "possibly shared"
		case "no":
			r.Measured = "own public address"
		default:
			r.Measured = "–"
		}
		if p.IPv4 == "public" && m.ipv4Shared == "yes" {
			r.Verdict = "short"
		} else if p.IPv4 == "public" && m.ipv4Shared == "no" {
			r.Verdict = "met"
		}
		add(r)
	}
	if p.IPv6 != "" || m.ipv6Changes > 0 {
		r := PlanRow{What: "IPv6 prefix", Promised: map[string]string{"static": "fixed", "dynamic": "can change", "none": "no IPv6", "": "not entered"}[p.IPv6]}
		switch {
		case m.ipv6Changes > 0:
			r.Measured = fmt.Sprintf("changed %d time(s)", m.ipv6Changes)
			if p.IPv6 == "static" {
				r.Verdict = "short"
			}
		case m.ipv6Seen:
			r.Measured = "didn't change"
			if p.IPv6 == "static" {
				r.Verdict = "met"
			}
		default:
			r.Measured = "no IPv6 seen yet"
			if p.IPv6 == "static" || p.IPv6 == "dynamic" {
				r.Note = "this PC hasn't had an IPv6 address on this network"
			}
		}
		add(r)
	}
	pc.Subject, pc.Message = complaintDraft(p, pc.Rows, m)
	return pc
}

// complaintDraft writes a short, polite message listing only what fell short.
func complaintDraft(p ISPPlan, rows []PlanRow, m planMeasure) (string, string) {
	var issues []string
	for _, r := range rows {
		if r.Verdict == "short" || r.Verdict == "fail" {
			t := fmt.Sprintf("- %s: promised %s, measured %s", r.What, r.Promised, r.Measured)
			if r.Note != "" {
				t += " (" + r.Note + ")"
			}
			issues = append(issues, t)
		}
	}
	if m.restLat > 0 && m.eveningLat > m.restLat*1.3+5 {
		issues = append(issues, fmt.Sprintf("- Evenings (7–11 pm) are slower: %.0f ms vs %.0f ms the rest of the day", m.eveningLat, m.restLat))
	}
	if m.evLoss > 1 {
		issues = append(issues, fmt.Sprintf("- Packet loss in the evening: %.1f%%", m.evLoss))
	}
	if len(issues) == 0 {
		return "", ""
	}
	subject := "Connection not meeting my plan"
	if p.CustomerID != "" {
		subject += " (customer ID " + p.CustomerID + ")"
	}
	var b strings.Builder
	b.WriteString("Hello,\n\n")
	plan := "my plan"
	if p.Name != "" {
		plan = "my plan (" + p.Name + ")"
	}
	fmt.Fprintf(&b, "I've been measuring my connection and it isn't meeting %s.", plan)
	if p.CustomerID != "" {
		fmt.Fprintf(&b, " My customer ID is %s.", p.CustomerID)
	}
	b.WriteString("\n\n")
	b.WriteString(strings.Join(issues, "\n"))
	if m.tests > 0 {
		fmt.Fprintf(&b, "\n\nThis is based on %d speed tests and continuous monitoring with Network Warden. The full report is attached.", m.tests)
	} else {
		b.WriteString("\n\nThis is based on continuous monitoring with Network Warden. The full report is attached.")
	}
	b.WriteString("\n\nCould you please check my line and let me know what you find?\n\nThank you.\n")
	return subject, b.String()
}

// planCheck builds the section for a report.
func (e *Engine) planCheck(o ReportOptions, s Summary) PlanCheck {
	key := o.Network
	if key == "" {
		key = e.netKey()
	}
	cfg := e.Config()
	p := cfg.netPrefs(key).Plan
	if p.DownMbps == 0 && cfg.Speed.PlanDownMbps > 0 { // entered in the setup wizard, for every network
		p.DownMbps, p.UpMbps = cfg.Speed.PlanDownMbps, cfg.Speed.PlanUpMbps
	}
	if o.Privacy {
		p.CustomerID = ""
	}
	return buildPlanCheck(p, e.measurePlan(o, s, p.FloorMbps()))
}
