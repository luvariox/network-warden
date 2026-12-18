package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"math"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/luvariox/network-warden/internal/speed"
	"github.com/luvariox/network-warden/internal/store"
	"github.com/luvariox/network-warden/internal/trace"
)

// ReportOptions select what goes into a report.
type ReportOptions struct {
	From, To     time.Time
	DayFrom      int // daily window in minutes since midnight (0,0 = all day)
	DayTo        int
	ProblemsOnly bool
	Layers       []string
	Network      string
	Privacy      bool // hide IP addresses and network names
}

// Summary is the plain-language overview at the top of a report.
type Summary struct {
	From         int64          `json:"from"`
	To           int64          `json:"to"`
	UptimePct    float64        `json:"uptimePct"`
	DowntimeMin  float64        `json:"downtimeMin"`
	Outages      int            `json:"outages"`
	LongestMin   float64        `json:"longestMin"`
	Issues       int            `json:"issues"`
	ByLayer      map[string]int `json:"byLayer"`
	WorstHour    int            `json:"worstHour"` // hour of day with most loss (-1 = none)
	EveningLatMs float64        `json:"eveningLatMs"`
	RestLatMs    float64        `json:"restLatMs"`
	EveningLoss  float64        `json:"eveningLossPct"`
	RestLoss     float64        `json:"restLossPct"`
	SpeedTests   int            `json:"speedTests"`
	MedianDown   float64        `json:"medianDownMbps"`
	MedianUp     float64        `json:"medianUpMbps"`
	PlanMbps     float64        `json:"planMbps"`
	PlanPct      float64        `json:"planPct"`
	Grade        string         `json:"grade"` // ISP report card A–F
	Text         string         `json:"text"`
	Bullets      []string       `json:"bullets"`
}

func (e *Engine) networkNames() map[string]string {
	out := map[string]string{}
	nets, _ := e.store.Networks()
	cfg := e.Config()
	for k, raw := range nets {
		var p NetworkProfile
		if json.Unmarshal(raw, &p) == nil {
			out[k] = p.Name
		}
		if pr, ok := cfg.Networks[k]; ok && pr.Name != "" {
			out[k] = pr.Name
		}
	}
	return out
}

func (e *Engine) reportEvents(o ReportOptions) []store.Event {
	evs, _ := e.store.Events(store.EventFilter{From: o.From, To: o.To, DayFrom: o.DayFrom, DayTo: o.DayTo,
		ProblemsOnly: o.ProblemsOnly, Layers: o.Layers, Network: o.Network, Limit: 20000, WithNotes: true})
	return evs
}

// BuildSummary computes the overview for a period.
func (e *Engine) BuildSummary(from, to time.Time, o ReportOptions) Summary {
	o.From, o.To = from, to
	s := Summary{From: from.UnixMilli(), To: to.UnixMilli(), ByLayer: map[string]int{}, WorstHour: -1}
	evs := e.reportEvents(o)
	total := to.Sub(from).Minutes()
	for _, ev := range evs {
		switch ev.Kind {
		case "outage-end":
			s.Outages++
			m := float64(ev.DurMs) / 60000
			s.DowntimeMin += m
			s.LongestMin = math.Max(s.LongestMin, m)
		case "issue", "app":
			if ev.Level == "warn" || ev.Level == "bad" {
				s.Issues++
				s.ByLayer[ev.Layer]++
			}
		}
	}
	if total > 0 {
		s.UptimePct = math.Round(10000*(1-s.DowntimeMin/total)) / 100
	}
	// evening (19:00–23:00) vs rest, from hourly data of edge and ISP targets
	var eveLat, restLat, eveLoss, restLoss []float64
	hourLoss := make([]float64, 24)
	hourN := make([]float64, 24)
	ids := e.groupTargetIDs("edge", "isp")
	e.store.Hours(from, to, ids, func(r store.Row) {
		if o.Network != "" && r.Net != o.Network {
			return
		}
		h := time.Unix(r.A.T, 0).Hour()
		hourLoss[h] += r.A.Loss()
		hourN[h]++
		if h >= 19 && h < 23 {
			if r.A.Avg > 0 {
				eveLat = append(eveLat, float64(r.A.Avg))
			}
			eveLoss = append(eveLoss, r.A.Loss())
		} else {
			if r.A.Avg > 0 {
				restLat = append(restLat, float64(r.A.Avg))
			}
			restLoss = append(restLoss, r.A.Loss())
		}
	})
	s.EveningLatMs, s.RestLatMs = round1(mean(eveLat)), round1(mean(restLat))
	s.EveningLoss, s.RestLoss = round2(mean(eveLoss)), round2(mean(restLoss))
	worst := 0.0
	for h := 0; h < 24; h++ {
		if hourN[h] > 0 && hourLoss[h]/hourN[h] > worst && hourLoss[h]/hourN[h] > 0.5 {
			worst, s.WorstHour = hourLoss[h]/hourN[h], h
		}
	}
	// speed tests
	raw, _ := e.store.SpeedTests(from, to, 1000)
	var downs, ups []float64
	for _, b := range raw {
		var r speed.Result
		if json.Unmarshal(b, &r) == nil && r.Error == "" && r.DownMbps > 0 {
			downs = append(downs, r.DownMbps)
			ups = append(ups, r.UpMbps)
		}
	}
	s.SpeedTests = len(downs)
	s.MedianDown, s.MedianUp = round1(speed.Median(downs)), round1(speed.Median(ups))
	cfg := e.Config()
	s.PlanMbps = cfg.Speed.PlanDownMbps
	if o.Network != "" {
		if p := cfg.netPrefs(o.Network).Plan.DownMbps; p > 0 {
			s.PlanMbps = p
		}
	}
	if s.PlanMbps > 0 && s.MedianDown > 0 {
		s.PlanPct = math.Round(100 * s.MedianDown / s.PlanMbps)
	}
	s.Grade = ReportCard(s)
	s.Text, s.Bullets = summaryText(s)
	return s
}

// ReportCard grades the ISP from uptime, evening slowdown and plan speed.
func ReportCard(s Summary) string {
	score := 100.0
	switch {
	case s.UptimePct < 97:
		score -= 45
	case s.UptimePct < 99:
		score -= 25
	case s.UptimePct < 99.9:
		score -= 10
	}
	if s.RestLatMs > 0 && s.EveningLatMs > s.RestLatMs*1.5+10 {
		score -= 15
	}
	if s.EveningLoss > 1 {
		score -= 15
	}
	if s.PlanPct > 0 {
		switch {
		case s.PlanPct < 50:
			score -= 30
		case s.PlanPct < 80:
			score -= 15
		}
	}
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 45:
		return "D"
	}
	return "F"
}

func summaryText(s Summary) (string, []string) {
	var b []string
	if s.Outages == 0 {
		b = append(b, "No complete internet outages.")
	} else {
		b = append(b, fmt.Sprintf("%d outage(s), %s offline in total (longest %s). Uptime %.2f%%.", s.Outages, humanDur(time.Duration(s.DowntimeMin*float64(time.Minute))), humanDur(time.Duration(s.LongestMin*float64(time.Minute))), s.UptimePct))
	}
	if s.Issues > 0 {
		var parts []string
		keys := make([]string, 0, len(s.ByLayer))
		for k := range s.ByLayer {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return s.ByLayer[keys[i]] > s.ByLayer[keys[j]] })
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s %d", layerLabel(k), s.ByLayer[k]))
		}
		b = append(b, fmt.Sprintf("%d slowdowns or partial problems (%s).", s.Issues, strings.Join(parts, ", ")))
	}
	if s.RestLatMs > 0 && s.EveningLatMs > s.RestLatMs*1.3+5 {
		b = append(b, fmt.Sprintf("Evenings (7–11 pm) are slower: %.0f ms vs %.0f ms the rest of the day — a sign of ISP congestion at peak time.", s.EveningLatMs, s.RestLatMs))
	}
	if s.EveningLoss > s.RestLoss+0.5 {
		b = append(b, fmt.Sprintf("Packet loss rises in the evening: %.1f%% vs %.1f%%.", s.EveningLoss, s.RestLoss))
	}
	if s.WorstHour >= 0 {
		b = append(b, fmt.Sprintf("The worst hour of the day is %02d:00–%02d:00.", s.WorstHour, (s.WorstHour+1)%24))
	}
	if s.SpeedTests > 0 {
		t := fmt.Sprintf("%d speed test(s): median %.0f↓ / %.0f↑ Mbps", s.SpeedTests, s.MedianDown, s.MedianUp)
		if s.PlanPct > 0 {
			t += fmt.Sprintf(" — %.0f%% of the %.0f Mbps plan", s.PlanPct, s.PlanMbps)
		}
		b = append(b, t+".")
	}
	head := "A good period."
	switch s.Grade {
	case "C":
		head = "Usable, with noticeable problems."
	case "D", "F":
		head = "A poor period — worth raising with your ISP."
	case "B":
		head = "Mostly fine, with a few problems."
	}
	return head + " " + strings.Join(b, " "), b
}

func layerLabel(l string) string {
	m := map[string]string{"link": "this PC", "lan": "router/Wi-Fi", "wifi": "Wi-Fi", "isp": "ISP", "edge": "upstream", "dns": "DNS", "web": "websites",
		"region": "international", "app": "apps", "game": "games", "other": "other"}
	if v, ok := m[l]; ok {
		return v
	}
	return l
}

func (e *Engine) groupTargetIDs(groups ...string) []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	want := map[string]bool{}
	for _, g := range groups {
		want[g] = true
	}
	var ids []string
	for _, id := range e.order {
		if ts := e.targets[id]; ts != nil && want[ts.T.Group] {
			ids = append(ids, id)
		}
	}
	return ids
}

func mean(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	var s float64
	for _, x := range v {
		s += x
	}
	return s / float64(len(v))
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
func round2(v float64) float64 { return math.Round(v*100) / 100 }

// IPv4 addresses, and anything that looks like an IPv6 address (checked with
// net.ParseIP, so shortened forms like 2001:db8::7 and prefixes are caught too).
var ipRe = regexp.MustCompile(`\b(\d{1,3}\.){3}\d{1,3}\b|[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}`)

// redact hides IP addresses when privacy mode is on (keeps well-known public resolvers).
func redact(s string, on bool) string {
	if !on {
		return s
	}
	return ipRe.ReplaceAllStringFunc(s, func(ip string) string {
		if strings.Contains(ip, ":") {
			if net.ParseIP(ip) == nil && net.ParseIP(ip+"0") == nil { // "2001:db8::" or "2001:db8:1:" (prefixes)
				return ip // a time like 12:30:45, not an address
			}
			switch ip {
			case "2606:4700:4700::1111", "2001:4860:4860::8888":
				return ip
			}
			return "x:x::x"
		}
		switch ip {
		case "1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1", "8.8.4.4":
			return ip
		}
		return "x.x.x.x"
	})
}

// ---------- printable HTML report ----------

var reportTmpl = template.Must(template.New("r").Funcs(template.FuncMap{
	"time": func(ms int64) string { return time.UnixMilli(ms).Format("Mon Jan 2 15:04:05") },
	"date": func(ms int64) string { return time.UnixMilli(ms).Format("Jan 2, 2006 15:04") },
	"lvl": func(l string) string {
		return map[string]string{"bad": "Problem", "warn": "Degraded", "ok": "Recovered", "info": "Info"}[l]
	},
	"dur":   func(ms int64) string { return humanDur(time.Duration(ms) * time.Millisecond) },
	"lines": func(s string) []string { return strings.Split(s, "\n") },
	"st": func(s string) string {
		switch statusRank(s) {
		case 0:
			return "bad"
		case 1:
			return "warn"
		}
		return "ok"
	},
	"verdictText": func(v string) string {
		return map[string]string{"met": "✓ Met", "short": "✗ Below promise", "fail": "✗ Below guaranteed minimum"}[v]
	},
	"verdictClass": func(v string) string { return map[string]string{"met": "ok", "short": "warn", "fail": "bad"}[v] },
}).Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Network report {{date .S.From}} – {{date .S.To}}</title>
<style>
body{font:14px/1.5 system-ui,Segoe UI,sans-serif;color:#1a1d24;max-width:1000px;margin:24px auto;padding:0 16px}
details.tech{margin:6px 0 2px}details.tech summary{cursor:pointer;color:#333;font-size:12.5px}table.inner{font-size:12px;margin-top:4px}table.inner td,table.inner th{padding:2px 6px}
h1{font-size:22px;margin:0}h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #ddd;padding-bottom:4px}
.meta{color:#555}.grade{display:inline-block;font-size:34px;font-weight:700;width:56px;height:56px;line-height:56px;text-align:center;border-radius:12px;background:#eef3ff;margin-right:14px;vertical-align:middle}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{border-bottom:1px solid #eee;padding:5px 6px;text-align:left;vertical-align:top}
th{background:#f6f7f9}.bad{color:#c62828}.warn{color:#b26a00}.ok{color:#2e7d32}.note{background:#fffbe6;padding:2px 6px;border-radius:4px;display:block;margin-top:3px}
.kv td:first-child{color:#555;width:220px}pre{font-size:12px;background:#f6f7f9;padding:8px;border-radius:6px;white-space:pre-wrap}
@media print{body{margin:0}h2{page-break-after:avoid}tr{page-break-inside:avoid}}
</style></head><body>
<h1>Internet connection report</h1>
<p class="meta">{{date .S.From}} – {{date .S.To}}{{if .Window}} · daily window {{.Window}}{{end}}{{if .Net}} · network: {{.Net}}{{end}}{{if .O.ProblemsOnly}} · problems only{{end}}<br>
Generated {{.Now}} by Network Warden {{.Version}}. Times are local ({{.TZ}}).</p>
<h2>Summary</h2>
<p><span class="grade">{{.S.Grade}}</span>{{.S.Text}}</p>
<table class="kv">
<tr><td>Uptime</td><td>{{printf "%.2f" .S.UptimePct}}% ({{.S.Outages}} outages, {{printf "%.0f" .S.DowntimeMin}} min offline)</td></tr>
<tr><td>Slowdowns / partial problems</td><td>{{.S.Issues}}</td></tr>
{{if .S.RestLatMs}}<tr><td>Latency evening vs rest of day</td><td>{{printf "%.0f" .S.EveningLatMs}} ms vs {{printf "%.0f" .S.RestLatMs}} ms</td></tr>
<tr><td>Packet loss evening vs rest</td><td>{{printf "%.2f" .S.EveningLoss}}% vs {{printf "%.2f" .S.RestLoss}}%</td></tr>{{end}}
{{if .S.SpeedTests}}<tr><td>Speed (median of {{.S.SpeedTests}} tests)</td><td>{{printf "%.0f" .S.MedianDown}} Mbps down / {{printf "%.0f" .S.MedianUp}} Mbps up{{if .S.PlanPct}} — {{printf "%.0f" .S.PlanPct}}% of the {{printf "%.0f" .S.PlanMbps}} Mbps plan{{end}}</td></tr>{{end}}
</table>
{{with .P}}<h2>Your plan vs reality</h2>
{{if .Known}}<p class="meta">{{if .Plan.ISP}}{{.Plan.ISP}}{{end}}{{if .Plan.Name}} · {{.Plan.Name}}{{end}}{{if .Plan.CustomerID}} · customer ID {{.Plan.CustomerID}}{{end}}{{if .Plan.Price}} · {{printf "%g" .Plan.Price}} {{.Plan.Currency}} a month{{end}}</p>{{end}}
<table><tr><th>What</th><th>Promised</th><th>Measured</th><th></th></tr>
{{range .Rows}}<tr><td>{{.What}}{{if .Note}}<br><small>{{.Note}}</small>{{end}}</td><td>{{.Promised}}</td><td>{{.Measured}}</td><td class="{{verdictClass .Verdict}}">{{verdictText .Verdict}}</td></tr>{{end}}</table>
<p class="meta">{{if not .Known}}No plan details were entered, so measurements are shown without pass/fail. Add what you pay for under Network → Settings for this network. {{end}}Speeds count as met at 80% or more of the promise (protocol overhead and busy hours take some). {{if not .Tests}}No speed tests ran in this period; run a full speed test to measure each route. {{end}}</p>
{{if .Message}}<p><b>Message for your ISP</b> (copy and send with this report)</p><pre>Subject: {{.Subject}}

{{.Message}}</pre>{{end}}
{{end}}
<h2>Your connection</h2>
{{with .C}}<table class="kv">
{{if .ISP}}<tr><td>Internet provider</td><td>{{.ISP}}{{if .ASN}} (AS{{.ASN}}{{if .ASName}} {{.ASName}}{{end}}){{end}}</td></tr>{{end}}
{{if .Name}}<tr><td>Network</td><td>{{.Name}}</td></tr>{{end}}
{{if .PublicIPv4}}<tr><td>Public IP address</td><td><b>{{.PublicIPv4}}</b></td></tr>{{end}}
{{if .PublicIPv6}}<tr><td>IPv6 address{{if gt (len .PublicIPv6) 1}}es{{end}}</td><td>{{range .PublicIPv6}}{{.}}<br>{{end}}</td></tr>{{end}}
{{if .ISPHop}}<tr><td>ISP gateway (first hop)</td><td>{{.ISPHop}}</td></tr>{{end}}
{{if .Kind}}<tr><td>Connection</td><td>{{.Kind}}{{if .SSID}} "{{.SSID}}"{{end}}{{if .LinkMbps}}, link {{printf "%.0f" .LinkMbps}} Mbps{{end}}</td></tr>{{end}}
{{if .Router}}<tr><td>Router</td><td>{{.Router}}</td></tr>{{end}}
{{if .DNS}}<tr><td>DNS servers</td><td>{{range $i, $d := .DNS}}{{if $i}}, {{end}}{{$d}}{{end}}</td></tr>{{end}}
{{if .CGNAT}}<tr><td>Shared address (CGNAT)</td><td>{{.CGNAT}}{{if .CGNATNote}} — {{.CGNATNote}}{{end}}</td></tr>{{end}}
{{if .Edge}}<tr><td>Cloudflare entry point</td><td>{{.Edge}}</td></tr>{{end}}
</table>
{{if .Hidden}}<p class="meta">Privacy mode is on, so IP addresses and network names are left out. Turn it off when sending this to your ISP so they can find your connection.</p>
{{else if .Current}}<p class="meta">Addresses as of when this report was made.{{if not .IPChanges}} No address changes were recorded in this period.{{end}}</p>
{{else}}<p class="meta">This report covers a network you're no longer on, so its current addresses aren't known; changes recorded at the time are listed below.</p>{{end}}
{{if .IPChanges}}<p><b>Address changes in this period</b></p><table><tr><th>Time</th><th>Change</th></tr>
{{range .IPChanges}}<tr><td>{{time .T}}</td><td>{{.Title}}{{if .Detail}}<br><small>{{.Detail}}</small>{{end}}</td></tr>{{end}}</table>{{end}}
{{end}}
<h2>Events ({{len .Events}})</h2>
{{if .Events}}<table><tr><th>Time</th><th>Type</th><th>What happened</th><th>Duration</th></tr>
{{range .Events}}<tr><td>{{time .T}}</td><td class="{{.Level}}">{{lvl .Level}}</td><td><b>{{.Title}}</b>{{if .Detail}}<br>{{range lines .Detail}}{{.}}<br>{{end}}{{end}}{{range .Notes}}<span class="note">📝 {{.Text}}</span>{{end}}
{{if .Ev}}<details open class="tech"><summary>Technical details: servers tested when it started</summary><table class="inner"><tr><th>Server</th><th>Address</th><th>Protocol / port</th><th>Result</th><th>Lost</th><th>Reply time</th></tr>
{{range .Ev.Servers}}<tr><td>{{.Name}}</td><td>{{if .IP}}{{.IP}}{{else}}not resolved{{end}}{{if .Host}}<br><small>{{.Host}}</small>{{end}}</td><td>{{.Proto}}{{if .Port}} {{.Port}}{{end}}</td><td class="{{st .Status}}">{{.Status}}{{if .Detail}}<br><small>{{.Detail}}</small>{{end}}</td><td>{{printf "%.0f" .Loss}}%</td><td>{{if .Ms}}{{printf "%.0f" .Ms}} ms{{if .NormalMs}}<br><small>normally {{printf "%.0f" .NormalMs}} ms</small>{{end}}{{else}}–{{end}}</td></tr>{{end}}</table></details>{{end}}
{{range .Routes}}<details open class="tech"><summary>Route to {{.TargetName}} at {{time .At}}: {{.Summary}}</summary><table class="inner"><tr><th>Hop</th><th>Address</th><th>Network</th><th>Loss</th><th>Avg</th><th>Worst</th></tr>
{{range .Hops}}<tr><td>{{.TTL}}</td><td>{{if .IP}}{{.IP}}{{else}}*{{end}}{{if .Host}}<br><small>{{.Host}}</small>{{end}}</td><td>{{if .ASN}}AS{{.ASN}} {{.ASName}}{{end}}</td><td>{{printf "%.0f" .Loss}}%</td><td>{{printf "%.1f" .Avg}} ms</td><td>{{printf "%.1f" .Worst}} ms</td></tr>{{end}}</table></details>{{end}}</td><td>{{if .DurMs}}{{dur .DurMs}}{{end}}</td></tr>
{{end}}</table>{{else}}<p>No events in this period.</p>{{end}}
{{if .Traces}}<h2>Traceroutes captured during problems</h2>
{{range .Traces}}<p><b>{{.TargetName}}</b> — {{time .At}} ({{.Reason}})<br>{{.Summary}}</p>
<table><tr><th>Hop</th><th>Address</th><th>Network</th><th>Loss</th><th>Avg</th><th>Worst</th></tr>
{{range .Hops}}<tr><td>{{.TTL}}</td><td>{{if .IP}}{{.IP}}{{else}}*{{end}}{{if .Host}}<br><small>{{.Host}}</small>{{end}}</td><td>{{if .ASN}}AS{{.ASN}} {{.ASName}}{{end}}</td><td>{{printf "%.0f" .Loss}}%</td><td>{{printf "%.1f" .Avg}} ms</td><td>{{printf "%.1f" .Worst}} ms</td></tr>{{end}}
</table>{{end}}{{end}}
{{if .Speeds}}<h2>Speed tests</h2><table><tr><th>Time</th><th>Down</th><th>Up</th><th>Idle → loaded latency</th><th>Bufferbloat</th><th>Responsiveness</th></tr>
{{range .Speeds}}<tr><td>{{time .At}}</td><td>{{printf "%.0f" .DownMbps}} Mbps</td><td>{{printf "%.0f" .UpMbps}} Mbps</td><td>{{printf "%.0f" .IdleMs}} → {{printf "%.0f" .DownLoaded}} ms</td><td>{{.Grade}}</td><td>{{.RPM}} RPM</td></tr>{{end}}</table>{{end}}
<h2>How this was measured</h2>
<p>Network Warden runs on this PC and measures continuously: the router, the ISP's own network, servers inside the country, international gateways, the nearest internet edges (Cloudflare, Google), DNS, and regions abroad. A problem is only reported when it lasts at least {{.Persist}} seconds and affects most servers of a layer, so a single slow server is not blamed on the ISP. Speed tests are paused from the measurement history so they don't count as problems.</p>
</body></html>`))

// reportEvent is an event row with its technical details and linked routes.
type reportEvent struct {
	store.Event
	Ev     *Evidence
	Routes []trace.Result
}

// reportConn is the "Your connection" section: what an ISP needs to find
// this line in their records.
type reportConn struct {
	Current    bool     // describes the network the report is about
	Name       string   // network name (hidden in privacy mode)
	ISP, ASN   string   // provider and AS number
	ASName     string   // registered AS name
	PublicIPv4 string   // public address the internet sees
	PublicIPv6 []string // this PC's global IPv6 addresses
	ISPHop     string   // first router inside the ISP
	Kind       string   // Ethernet / Wi-Fi
	SSID       string
	LinkMbps   float64
	Router     string
	DNS        []string
	CGNAT      string // yes | possible | no
	CGNATNote  string
	Edge       string // Cloudflare data centre the traffic enters
	IPChanges  []store.Event
	Hidden     bool // privacy mode: addresses left out
}

func (e *Engine) reportConnection(o ReportOptions, names map[string]string) reportConn {
	e.mu.RLock()
	n, a := e.net, e.adapter
	e.mu.RUnlock()
	c := reportConn{Current: o.Network == "" || o.Network == n.Key, Hidden: o.Privacy}
	if !c.Current { // a past network: only what was stored about it
		nets, _ := e.store.Networks()
		for _, raw := range nets {
			var p NetworkProfile
			if json.Unmarshal(raw, &p) == nil && p.Key == o.Network {
				c.ISP, c.ASN = p.ISP, p.ASN
			}
		}
		if !o.Privacy {
			c.Name = names[o.Network]
		}
	} else {
		c.ISP, c.ASN, c.ASName, c.Edge = n.ISP, n.ASN, n.ASName, n.Colo
		c.Kind, c.LinkMbps = a.Kind, a.LinkMbps
		if n.NAT.Checked {
			c.CGNAT, c.CGNATNote = n.NAT.CGNAT, n.NAT.CGNATNote
		}
		if !o.Privacy {
			c.Name, c.SSID = n.Name, n.SSID
			c.PublicIPv4, c.PublicIPv6 = n.PublicIP, a.IPv6Global
			c.ISPHop, c.Router, c.DNS = n.ISPHop, a.Gateway, a.DNS
		}
	}
	if !o.Privacy { // address changes during the period, whatever the report filters
		evs, _ := e.store.Events(store.EventFilter{From: o.From, To: o.To, Network: o.Network, Limit: 20000})
		for _, ev := range evs {
			if ev.Kind == "change" && (ev.Title == "Public IP changed" || ev.Title == "IPv6 prefix changed" || strings.HasPrefix(ev.Title, "Switched network")) {
				c.IPChanges = append(c.IPChanges, ev)
			}
		}
		sort.Slice(c.IPChanges, func(i, j int) bool { return c.IPChanges[i].T < c.IPChanges[j].T })
	}
	return c
}

// WriteReport renders the printable HTML report.
func (e *Engine) WriteReport(w io.Writer, o ReportOptions) error {
	evs := e.reportEvents(o)
	s := e.BuildSummary(o.From, o.To, o)
	names := e.networkNames()
	for i := range evs {
		evs[i].Title = redact(evs[i].Title, o.Privacy)
		evs[i].Detail = redact(evs[i].Detail, o.Privacy)
	}
	// oldest first reads better in a report
	sort.Slice(evs, func(i, j int) bool { return evs[i].T < evs[j].T })
	// traceroutes: shown under the problem they were captured for, others in their own section
	var traces []trace.Result
	routes := map[int64][]trace.Result{}
	problems := map[int64]bool{}
	for _, ev := range evs {
		problems[ev.ID] = ev.Kind == "issue" || ev.Kind == "outage" || ev.Kind == "app"
	}
	var rows []reportEvent
	for _, ev := range evs {
		if ev.Kind == "trace" && len(ev.Data) > 0 {
			var r trace.Result
			if json.Unmarshal(ev.Data, &r) == nil {
				if o.Privacy {
					for i := range r.Hops {
						if i < 3 {
							r.Hops[i].IP, r.Hops[i].Host = "x.x.x.x", ""
						}
					}
				}
				if r.ForEvent != 0 && problems[r.ForEvent] {
					routes[r.ForEvent] = append(routes[r.ForEvent], r)
					continue // shown under its problem
				}
				traces = append(traces, r)
			}
		}
		rows = append(rows, reportEvent{Event: ev})
	}
	for i := range rows {
		rows[i].Routes = routes[rows[i].ID]
		if problems[rows[i].ID] && len(rows[i].Data) > 0 {
			var x Evidence
			if json.Unmarshal(rows[i].Data, &x) == nil && len(x.Servers) > 0 {
				for j := range x.Servers {
					x.Servers[j].IP = redact(x.Servers[j].IP, o.Privacy)
					x.Servers[j].Host = redact(x.Servers[j].Host, o.Privacy)
					x.Servers[j].Detail = redact(x.Servers[j].Detail, o.Privacy)
				}
				rows[i].Ev = &x
			}
		}
	}
	var speeds []speed.Result
	raw, _ := e.store.SpeedTests(o.From, o.To, 200)
	for _, b := range raw {
		var r speed.Result
		if json.Unmarshal(b, &r) == nil && r.Error == "" {
			speeds = append(speeds, r)
		}
	}
	window := ""
	if o.DayFrom != 0 || o.DayTo != 0 {
		window = fmt.Sprintf("%02d:%02d–%02d:%02d", o.DayFrom/60, o.DayFrom%60, o.DayTo/60, o.DayTo%60)
	}
	netName := ""
	if o.Network != "" && !o.Privacy {
		netName = names[o.Network]
	}
	zone, _ := time.Now().Zone()
	return reportTmpl.Execute(w, map[string]any{
		"S": s, "O": o, "C": e.reportConnection(o, names), "P": e.planCheck(o, s), "Events": rows, "Traces": traces, "Speeds": speeds, "Window": window, "Net": netName,
		"Now": time.Now().Format("Jan 2, 2006 15:04"), "Version": appVersion, "TZ": zone, "Persist": e.Config().Thresholds.PersistSec,
	})
}

// WriteEvidence writes a ZIP with the report, CSVs and raw data for an ISP complaint.
func (e *Engine) WriteEvidence(w io.Writer, o ReportOptions) error {
	e.store.Flush()
	z := zip.NewWriter(w)
	add := func(name string, fn func(io.Writer) error) error {
		f, err := z.Create(name)
		if err != nil {
			return err
		}
		return fn(f)
	}
	names := e.networkNames()
	if o.Privacy {
		names = map[string]string{}
	}
	steps := []struct {
		name string
		fn   func(io.Writer) error
	}{
		{"report.html", func(w io.Writer) error { return e.WriteReport(w, o) }},
		{"events.csv", func(w io.Writer) error {
			var buf bytes.Buffer
			err := e.store.ExportEvents(&buf, store.EventFilter{From: o.From, To: o.To, DayFrom: o.DayFrom, DayTo: o.DayTo, ProblemsOnly: o.ProblemsOnly, Network: o.Network}, names, eventTechnical)
			_, werr := io.WriteString(w, redact(buf.String(), o.Privacy))
			if err != nil {
				return err
			}
			return werr
		}},
		{"measurements-hourly.csv", func(w io.Writer) error {
			return e.store.ExportMeasurements(w, store.ExportOptions{From: o.From, To: o.To, DayFrom: o.DayFrom, DayTo: o.DayTo, Hourly: true, NetNames: names})
		}},
		{"speedtests.json", func(w io.Writer) error {
			raw, err := e.store.SpeedTests(o.From, o.To, 1000)
			if err != nil {
				return err
			}
			b, _ := json.MarshalIndent(raw, "", "  ")
			_, err = io.WriteString(w, redact(string(b), o.Privacy))
			return err
		}},
		{"traceroutes.json", func(w io.Writer) error {
			raw, err := e.store.Traces("", o.From, o.To, 500)
			if err != nil {
				return err
			}
			b, _ := json.MarshalIndent(raw, "", "  ")
			_, err = io.WriteString(w, redact(string(b), o.Privacy))
			return err
		}},
		{"README.txt", func(w io.Writer) error {
			_, err := fmt.Fprintf(w, "Network Warden evidence pack\r\nPeriod: %s to %s\r\n\r\nreport.html - printable summary with all events, traceroutes and speed tests\r\nevents.csv - every event (opens in Excel)\r\nmeasurements-hourly.csv - hourly latency, loss and jitter per server\r\nspeedtests.json, traceroutes.json - raw data\r\n",
				o.From.Format(time.RFC1123), o.To.Format(time.RFC1123))
			return err
		}},
	}
	if !o.Privacy {
		steps = append(steps, struct {
			name string
			fn   func(io.Writer) error
		}{"measurements-minute.csv", func(w io.Writer) error {
			return e.store.ExportMeasurements(w, store.ExportOptions{From: o.From, To: o.To, DayFrom: o.DayFrom, DayTo: o.DayTo, NetNames: names})
		}})
	}
	for _, s := range steps {
		if err := add(s.name, s.fn); err != nil {
			z.Close()
			return err
		}
	}
	return z.Close()
}
