package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/luvariox/network-warden/internal/probe"
	"github.com/luvariox/network-warden/internal/store"
	"github.com/luvariox/network-warden/internal/trace"
)

func TestAppEvidence(t *testing.T) {
	checks := []probe.AppCheck{
		{ID: "api", Name: "Messages", Kind: "https", URL: "https://discord.com/api"},
		{ID: "voice", Name: "Voice servers", Kind: "udp", Host: "sg.discord.media", Port: 50001},
	}
	res := []probe.AppResult{
		{CheckID: "api", Name: "Messages", Status: "ok", Ms: 40, IP: "203.0.113.5"},
		{CheckID: "voice", Name: "Voice servers", Status: "fail", Step: "udp", LossPct: 100, IP: "198.51.100.7", Detail: "no replies"},
	}
	ev := appEvidence(checks, res)
	if ev == nil || len(ev.Servers) != 2 || ev.Servers[0].Name != "Voice servers" {
		t.Fatalf("failed check should come first: %+v", ev)
	}
	v := ev.Servers[0]
	if v.IP != "198.51.100.7" || v.Port != 50001 || v.Proto != "UDP" || v.Loss != 100 || !strings.Contains(v.Detail, "failed at udp") {
		t.Fatalf("%+v", v)
	}
	if ev.Servers[1].Port != 443 || ev.Servers[1].Proto != "HTTPS" {
		t.Fatalf("%+v", ev.Servers[1])
	}
	ip, name := ev.firstFailedIP()
	if ip.String() != "198.51.100.7" || name != "Voice servers" {
		t.Fatal(ip, name)
	}
	if d := v.describe(); !strings.Contains(d, "UDP sg.discord.media (198.51.100.7) port 50001, fail, 100% lost") {
		t.Fatal(d)
	}
	// private addresses aren't traced
	ev.Servers[0].IP = "192.168.1.1"
	if ip, _ := ev.firstFailedIP(); ip != nil {
		t.Fatal("traced a private address")
	}
	// at most 12 servers are kept
	many := make([]probe.AppResult, 30)
	for i := range many {
		many[i] = probe.AppResult{CheckID: "x", Status: "ok"}
	}
	if got := appEvidence(nil, many); len(got.Servers) != maxEvidenceServers {
		t.Fatal(len(got.Servers))
	}
}

func TestLayerEvidenceAndReport(t *testing.T) {
	e := newTestEngine(t)
	// pick an enabled group with targets, mark them as measured
	e.mu.Lock()
	group := ""
	for _, id := range e.order {
		if ts := e.targets[id]; ts.T.Enabled && ts.T.Method == "icmp" {
			group = ts.T.Group
			break
		}
	}
	n := 0
	for _, id := range e.order {
		ts := e.targets[id]
		if ts.T.Group == group && ts.T.Enabled {
			ts.status, ts.stats.Loss, ts.stats.Avg, ts.baseline = "down", 100, 0, 35
			if n == 1 {
				ts.status, ts.stats.Loss, ts.stats.Avg = "ok", 0, 36.2
			}
			n++
		}
	}
	e.mu.Unlock()
	if group == "" || n < 2 {
		t.Skip("no suitable group in defaults")
	}
	ev := e.layerEvidence(group, false)
	if ev == nil || len(ev.Servers) != min(n, maxEvidenceServers) || ev.Servers[0].Status != "down" || ev.Servers[0].NormalMs != 35 {
		t.Fatalf("%+v", ev)
	}

	// a problem with evidence and its route appear together in the report
	ev.Servers[0].IP = "198.51.100.200"
	p := e.addEvent(store.Event{Level: "bad", Kind: "issue", Layer: "isp", Title: "Your ISP: unreachable", Data: ev.data()})
	r := trace.Result{TargetName: "ISP gateway", At: time.Now().UnixMilli(), Reached: true, Summary: "Path ok", ForEvent: p.ID,
		Hops: []trace.Hop{{TTL: 1, IP: "192.168.1.1"}, {TTL: 2, IP: "10.0.0.1"}, {TTL: 3, IP: "100.64.1.1"}, {TTL: 4, IP: "198.51.101.1", ASN: "64500", ASName: "EXAMPLE"}}}
	data, _ := json.Marshal(r)
	e.addEvent(store.Event{Level: "info", Kind: "trace", Title: "Traceroute to ISP gateway during the issue", Data: data})
	other := trace.Result{TargetName: "Scheduled", At: time.Now().UnixMilli(), Hops: []trace.Hop{{TTL: 1, IP: "192.168.1.1"}}}
	data, _ = json.Marshal(other)
	e.addEvent(store.Event{Level: "info", Kind: "trace", Title: "Scheduled traceroute", Data: data})

	var buf bytes.Buffer
	o := ReportOptions{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Minute)}
	if err := e.WriteReport(&buf, o); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, want := range []string{"Technical details", "198.51.100.200", "normally 35 ms", "Route to ISP gateway", "AS64500 EXAMPLE", "Traceroutes captured during problems", "Scheduled"} {
		if !strings.Contains(s, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Count(s, "Route to ISP gateway") != 1 || strings.Contains(s, "Traceroute to ISP gateway during the issue") {
		t.Error("linked route shown twice")
	}

	// privacy mode hides server addresses and the first hops of routes (near you)
	buf.Reset()
	o.Privacy = true
	e.WriteReport(&buf, o)
	if s := buf.String(); strings.Contains(s, "198.51.100.200") || strings.Contains(s, "192.168.1.1") || strings.Contains(s, "100.64.1.1") || !strings.Contains(s, "Technical details") {
		t.Error("privacy mode leaked an address")
	}

	// CSV column
	var csvBuf bytes.Buffer
	e.store.Flush()
	if err := e.store.ExportEvents(&csvBuf, store.EventFilter{From: o.From, To: o.To}, nil, eventTechnical); err != nil {
		t.Fatal(err)
	}
	if c := csvBuf.String(); !strings.Contains(c, "technical details") || !strings.Contains(c, "198.51.100.200") {
		t.Fatal(c)
	}
}
