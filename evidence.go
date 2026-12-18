package main

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/luvariox/network-warden/internal/probe"
	"github.com/luvariox/network-warden/internal/store"
	"github.com/luvariox/network-warden/internal/trace"
)

// Each problem event keeps the technical details an ISP needs to investigate:
// which servers were tested (name, address, port, protocol), what was measured
// against their normal, and, where possible, a traceroute captured at the time.

// EvidenceServer is one server measured when a problem started.
type EvidenceServer struct {
	Name     string  `json:"name"`
	Host     string  `json:"host,omitempty"`
	IP       string  `json:"ip,omitempty"`
	Port     int     `json:"port,omitempty"`
	Proto    string  `json:"proto,omitempty"`  // ICMP, TCP, UDP, HTTPS, DNS…
	Status   string  `json:"status,omitempty"` // ok | slow | degraded | down | fail …
	Loss     float64 `json:"loss"`             // percent of tries without a reply
	Ms       float64 `json:"ms,omitempty"`     // average reply time
	NormalMs float64 `json:"normalMs,omitempty"`
	Detail   string  `json:"detail,omitempty"`
}

// Evidence is stored as a problem event's Data.
type Evidence struct {
	Servers []EvidenceServer `json:"servers,omitempty"`
}

const maxEvidenceServers = 12

func protoName(method string) string {
	switch strings.ToLower(method) {
	case "icmp":
		return "ICMP (ping)"
	case "http", "https":
		return "HTTPS"
	case "discord-voice":
		return "UDP"
	}
	return strings.ToUpper(method)
}

func statusRank(s string) int {
	switch s {
	case "down", "fail", "blocked", "outage":
		return 0
	case "bad", "degraded", "slow", "warn":
		return 1
	}
	return 2
}

func sortEvidence(sv []EvidenceServer) []EvidenceServer {
	sort.SliceStable(sv, func(i, j int) bool { return statusRank(sv[i].Status) < statusRank(sv[j].Status) })
	if len(sv) > maxEvidenceServers {
		sv = sv[:maxEvidenceServers]
	}
	return sv
}

// layerEvidence lists the servers of a group (all groups for an outage), worst first.
func (e *Engine) layerEvidence(groupID string, outage bool) *Evidence {
	e.mu.RLock()
	var sv []EvidenceServer
	for _, id := range e.order {
		ts := e.targets[id]
		if ts == nil || !ts.T.Enabled {
			continue
		}
		if outage {
			if ts.status != "down" {
				continue
			}
		} else if ts.T.Group != groupID {
			continue
		}
		s := EvidenceServer{Name: ts.T.Name, Host: ts.T.Host, Port: ts.T.Port, Proto: protoName(ts.T.Method), Status: ts.status,
			Loss: round1(ts.stats.Loss), Ms: round1(ts.stats.Avg), NormalMs: round1(ts.baseline), Detail: ts.detail}
		if ts.ip != nil {
			s.IP = ts.ip.String()
		} else if ip := net.ParseIP(ts.T.Host); ip != nil {
			s.IP = ip.String()
		}
		if s.Host == s.IP {
			s.Host = ""
		}
		sv = append(sv, s)
	}
	e.mu.RUnlock()
	if len(sv) == 0 {
		return nil
	}
	return &Evidence{Servers: sortEvidence(sv)}
}

// appEvidence lists every check of an app with what it found.
func appEvidence(checks []probe.AppCheck, res []probe.AppResult) *Evidence {
	byID := map[string]probe.AppCheck{}
	for _, c := range checks {
		byID[c.ID] = c
	}
	var sv []EvidenceServer
	for _, r := range res {
		c := byID[r.CheckID]
		s := EvidenceServer{Name: r.Name, Host: c.Host, IP: r.IP, Port: c.Port, Proto: protoName(c.Kind), Status: r.Status,
			Loss: round1(r.LossPct), Ms: round1(r.Ms), Detail: r.Detail}
		if s.Host == "" && c.URL != "" {
			s.Host = c.URL
		}
		if s.Port == 0 && (c.Kind == "https" || c.URL != "") {
			s.Port = 443
		}
		if r.Step != "" && r.Status != probe.StatusOK {
			s.Detail = strings.TrimSpace("failed at " + r.Step + ". " + s.Detail)
		}
		sv = append(sv, s)
	}
	if len(sv) == 0 {
		return nil
	}
	return &Evidence{Servers: sortEvidence(sv)}
}

func (ev *Evidence) data() json.RawMessage {
	if ev == nil {
		return nil
	}
	b, _ := json.Marshal(ev)
	return b
}

// firstFailedIP picks the address to trace for an app problem.
func (ev *Evidence) firstFailedIP() (net.IP, string) {
	if ev == nil {
		return nil, ""
	}
	for _, s := range ev.Servers {
		if statusRank(s.Status) < 2 && s.IP != "" {
			if ip := net.ParseIP(s.IP); ip != nil && !ip.IsLoopback() && !ip.IsPrivate() {
				return ip, s.Name
			}
		}
	}
	return nil, ""
}

// traceForEvent traces the route to ip during a problem and links it to the event.
func (e *Engine) traceForEvent(eventID int64, key string, ip net.IP, name, why string) {
	if !e.Config().Checks.TraceOnIssue || ip == nil {
		return
	}
	e.mu.Lock()
	if e.tracing[key] {
		e.mu.Unlock()
		return
	}
	e.tracing[key] = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.tracing, key)
		e.mu.Unlock()
	}()
	r := trace.Run(ip, 30, 3, 1200*time.Millisecond)
	e.usage.Add("traces", float64(len(r.Hops)*3)*156)
	r.TargetID, r.TargetName, r.Reason, r.ForEvent = key, name, "during issue: "+why, eventID
	e.store.AddTrace(r.At, key, e.netKey(), r.Reason, r)
	data, _ := json.Marshal(r)
	e.addEvent(store.Event{Level: "info", Kind: "trace", Key: key, Layer: "app", Title: "Traceroute to " + name + " during the issue",
		Detail: r.Summary + "\nPath: " + strings.Join(r.ASPath, " → "), Data: data})
}

// describe is a one-line summary of a server for plain-text uses (CSV, alerts).
func (s EvidenceServer) describe() string {
	addr := s.IP
	if s.Host != "" && s.Host != s.IP {
		addr = s.Host + " (" + nonEmpty(s.IP, "not resolved") + ")"
	}
	if s.Port > 0 {
		addr += fmt.Sprintf(" port %d", s.Port)
	}
	out := fmt.Sprintf("%s: %s %s, %s", s.Name, s.Proto, addr, s.Status)
	if s.Loss > 0 {
		out += fmt.Sprintf(", %.0f%% lost", s.Loss)
	}
	if s.Ms > 0 {
		out += fmt.Sprintf(", %.0f ms", s.Ms)
		if s.NormalMs > 0 {
			out += fmt.Sprintf(" (normally %.0f ms)", s.NormalMs)
		}
	}
	return out
}

// eventTechnical is the CSV's "technical details" column for a problem event.
func eventTechnical(ev store.Event) string {
	if (ev.Kind != "issue" && ev.Kind != "outage" && ev.Kind != "app") || len(ev.Data) == 0 {
		return ""
	}
	var x Evidence
	if json.Unmarshal(ev.Data, &x) != nil {
		return ""
	}
	var parts []string
	for _, s := range x.Servers {
		parts = append(parts, s.describe())
	}
	return strings.Join(parts, " | ")
}
