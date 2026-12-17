package probe

// App experience checks: instead of "can I open a TCP connection to the app's
// website", each step an app really depends on is tested in order — DNS, the
// connection, the TLS handshake with the real server name, the actual endpoint —
// and, for voice/video, UDP. When something fails a control test tells apart
// "server down" from "the network is blocking this" (the method OONI Probe uses).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/luvariox/network-warden/internal/win"
)

// AppCheck is one thing an app needs (e.g. WhatsApp "Photos & videos").
type AppCheck struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"` // https | tls | tcp | udp | icmp | dns | discord-voice
	Host      string `json:"host,omitempty"`
	Port      int    `json:"port,omitempty"`
	URL       string `json:"url,omitempty"`
	AnyStatus bool   `json:"anyStatus,omitempty"` // any HTTP reply proves the path works
	Critical  bool   `json:"critical,omitempty"`  // app is unusable when this fails
	SlowMs    int    `json:"slowMs,omitempty"`    // above this the step is "slow"
}

// Step results.
const (
	StatusOK      = "ok"
	StatusSlow    = "slow"
	StatusFail    = "fail"
	StatusBlocked = "blocked"
)

// AppResult is the outcome of one AppCheck.
type AppResult struct {
	CheckID string  `json:"checkId"`
	Name    string  `json:"name"`
	Status  string  `json:"status"`
	Step    string  `json:"step,omitempty"` // dns | connect | tls | request | udp
	Kind    Kind    `json:"kind,omitempty"`
	Ms      float64 `json:"ms"`
	LossPct float64 `json:"lossPct,omitempty"`
	Detail  string  `json:"detail"`
	IP      string  `json:"ip,omitempty"`
	At      int64   `json:"at"`
}

// RunAppCheck executes one check.
func RunAppCheck(c AppCheck, timeout time.Duration) AppResult {
	r := AppResult{CheckID: c.ID, Name: c.Name, At: time.Now().UnixMilli()}
	switch c.Kind {
	case "udp":
		return runUDP(c, r)
	case "icmp":
		return runICMP(c, r, timeout)
	case "discord-voice":
		return runDiscordVoice(c, r, timeout)
	}
	host, port := c.Host, c.Port
	if c.URL != "" {
		u, err := url.Parse(c.URL)
		if err == nil {
			host = u.Hostname()
			if p := u.Port(); p != "" {
				port, _ = strconv.Atoi(p)
			} else if u.Scheme == "http" {
				port = 80
			} else {
				port = 443
			}
		}
	}
	if port == 0 {
		port = 443
	}
	start := time.Now()
	// 1. DNS (system resolver) with a tamper check against DNS-over-HTTPS
	ips, dnsRes := resolveChecked(host)
	if dnsRes != nil {
		*dnsRes = fillBase(*dnsRes, c, start)
		return *dnsRes
	}
	if c.Kind == "dns" {
		r.Status, r.Ms, r.Detail = StatusOK, Ms(time.Since(start)), fmt.Sprintf("resolved to %s", ips[0])
		return grade(r, c)
	}
	// 2-3. connect (+ TLS)
	var lastTLS TLSResult
	var ip net.IP
	for i, cand := range ips {
		if i >= 2 {
			break
		}
		ip = cand
		if c.Kind == "tcp" {
			d, err := TCP(ip, port, timeout, false)
			if err == nil {
				r.Status, r.IP, r.Ms = StatusOK, ip.String(), Ms(d)
				r.Detail = fmt.Sprintf("connected in %s", FmtDur(d))
				return grade(r, c)
			}
			lastTLS = TLSResult{Kind: Classify(err), Err: ShortErr(err)}
			continue
		}
		lastTLS = TLS(ip, port, host, true, timeout)
		if lastTLS.Kind == KindOK {
			break
		}
	}
	r.IP = ip.String()
	if lastTLS.Kind != KindOK {
		return fillBase(diagnoseConnectFailure(host, ip, port, lastTLS, timeout), c, start)
	}
	if c.Kind == "tls" {
		r.Status = StatusOK
		r.Ms = Ms(lastTLS.Connect + lastTLS.Handshake)
		r.Detail = fmt.Sprintf("connect %s · secure handshake %s", FmtDur(lastTLS.Connect), FmtDur(lastTLS.Handshake))
		return grade(r, c)
	}
	// 4. the real request
	u := c.URL
	if u == "" {
		u = "https://" + host + "/"
	}
	hr, err := HTTP(u, timeout+2*time.Second, HTTPOptions{DialIP: ip, MaxBody: 4 << 10})
	if err != nil {
		k := Classify(err)
		r.Status, r.Step, r.Kind = StatusFail, "request", k
		r.Detail = "request failed: " + Describe(k)
		if k == KindReset {
			r.Status = StatusBlocked
			r.Detail = "the connection was cut off after it was set up — typical of network filtering"
		}
		r.Ms = Ms(time.Since(start))
		return r
	}
	r.Ms = Ms(hr.TTFB)
	if !c.AnyStatus && (hr.Status >= 400 || hr.Status == 0) {
		r.Status, r.Step, r.Kind = StatusFail, "request", KindHTTP
		r.Detail = fmt.Sprintf("server replied HTTP %d", hr.Status)
		return r
	}
	r.Status = StatusOK
	r.Detail = fmt.Sprintf("connect %s · handshake %s · reply %s (HTTP %d)", FmtDur(hr.Connect), FmtDur(hr.TLS), FmtDur(hr.TTFB), hr.Status)
	return grade(r, c)
}

func fillBase(r AppResult, c AppCheck, start time.Time) AppResult {
	r.CheckID, r.Name, r.At = c.ID, c.Name, start.UnixMilli()
	if r.Ms == 0 {
		r.Ms = Ms(time.Since(start))
	}
	return r
}

func grade(r AppResult, c AppCheck) AppResult {
	slow := c.SlowMs
	if slow == 0 {
		slow = 1500
	}
	if r.Status == StatusOK && r.Ms > float64(slow) {
		r.Status = StatusSlow
		r.Detail = "slow: " + r.Detail
	}
	return r
}

// resolveChecked resolves host with the system resolver. It returns a non-nil
// failure result when the name can't be used, flagging DNS tampering when DNS-over-
// HTTPS gives a normal answer but the local resolver doesn't.
func resolveChecked(host string) ([]net.IP, *AppResult) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	sys, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	allBogon := len(sys) > 0
	for _, ip := range sys {
		if !IsBogon(ip) {
			allBogon = false
		}
	}
	if err == nil && !allBogon {
		return sys, nil
	}
	ref, derr := DoH(host, "A")
	var refIPs []net.IP
	for _, ip := range ref.IPs {
		if ip.To4() != nil && !IsBogon(ip) {
			refIPs = append(refIPs, ip)
		}
	}
	r := &AppResult{Step: "dns", Kind: KindDNS}
	switch {
	case derr == nil && len(refIPs) > 0 && allBogon:
		r.Status = StatusBlocked
		r.Detail = fmt.Sprintf("your DNS answers %s with %s, a fake address — the name is being blocked or redirected by your network", host, sys[0])
		r.IP = sys[0].String()
		return nil, r
	case derr == nil && len(refIPs) > 0:
		r.Status = StatusBlocked
		r.Detail = fmt.Sprintf("your DNS can't find %s but a secure DNS lookup can — your network's DNS is failing or blocking it", host)
		return nil, r
	case derr != nil && err != nil:
		r.Status = StatusFail
		r.Detail = "name lookups are failing (DNS down or no internet)"
		return nil, r
	}
	r.Status = StatusFail
	r.Detail = fmt.Sprintf("%s doesn't exist in DNS (the app may have moved this server)", host)
	return nil, r
}

// diagnoseConnectFailure runs control tests to tell blocking from outages.
func diagnoseConnectFailure(host string, ip net.IP, port int, t TLSResult, timeout time.Duration) AppResult {
	r := AppResult{Status: StatusFail, Kind: t.Kind, IP: ip.String()}
	if t.Connect == 0 {
		r.Step = "connect"
		switch t.Kind {
		case KindTimeout:
			r.Detail = fmt.Sprintf("can't reach the server (%s): no answer", ip)
		case KindRefused:
			r.Detail = "the server refused the connection"
		default:
			r.Detail = "can't connect: " + Describe(t.Kind)
		}
		// is it only this server, or a whole provider/IP range? compare against the DoH answer
		if ref, err := DoH(host, "A"); err == nil {
			for _, alt := range ref.IPs {
				if alt.To4() == nil || alt.Equal(ip) {
					continue
				}
				if _, err := TCP(alt, port, timeout, false); err == nil {
					r.Status = StatusBlocked
					r.Detail = fmt.Sprintf("the address your DNS gave (%s) is unreachable but %s works — likely blocked or misrouted by your network", ip, alt)
				}
				break
			}
		}
		return r
	}
	r.Step = "tls"
	switch t.Kind {
	case KindCert:
		r.Status = StatusBlocked
		r.Detail = "the secure connection presented a wrong certificate — something on the network (login page, filter or proxy) intercepted it"
		return r
	case KindReset, KindTimeout, KindProtocol:
		// control: same IP, harmless server name. If that handshake gets further, the
		// network is filtering on the name (SNI) — classic blocking.
		ctl := TLS(ip, port, "www.example.com", false, timeout)
		if ctl.Kind == KindOK || ctl.Kind == KindCert {
			r.Status = StatusBlocked
			r.Detail = fmt.Sprintf("the connection to %s is cut off during the secure handshake, but the same server answers for another name — your network is blocking %s by name", host, host)
			return r
		}
		r.Detail = "secure handshake failed: " + Describe(t.Kind)
		return r
	}
	r.Detail = "secure handshake failed: " + t.Err
	return r
}

func runUDP(c AppCheck, r AppResult) AppResult {
	r.Step = "udp"
	port := c.Port
	if port == 0 {
		port = 3478
	}
	rtts, lost, err := UDPBurst(net.JoinHostPort(c.Host, strconv.Itoa(port)), 5, 150*time.Millisecond, 1200*time.Millisecond)
	if err != nil {
		r.Status, r.Kind, r.Detail = StatusFail, Classify(err), "UDP test could not start: "+ShortErr(err)
		return r
	}
	r.LossPct = 100 * float64(lost) / 5
	if len(rtts) == 0 {
		r.Status, r.Kind = StatusFail, KindTimeout
		r.Detail = "no UDP replies — voice and video calls will fail or fall back to slow relays"
		return r
	}
	var sum time.Duration
	for _, d := range rtts {
		sum += d
	}
	r.Ms = Ms(sum / time.Duration(len(rtts)))
	r.Status = StatusOK
	r.Detail = fmt.Sprintf("UDP round trip %.0f ms, %.0f%% lost", r.Ms, r.LossPct)
	if r.LossPct >= 40 {
		r.Status = StatusFail
		r.Detail = "heavy UDP loss (" + strconv.Itoa(int(r.LossPct)) + "%) — calls will break up"
	} else if r.LossPct > 0 {
		r.Status = StatusSlow
	}
	return grade(r, c)
}

func runICMP(c AppCheck, r AppResult, timeout time.Duration) AppResult {
	r.Step = "connect"
	ips, fail := resolveChecked(c.Host)
	if fail != nil {
		fail.CheckID, fail.Name, fail.At = c.ID, c.Name, r.At
		return *fail
	}
	ok, lost := 0, 0
	var sum time.Duration
	for i := 0; i < 3; i++ {
		e := win.Echo(ips[0], 0, 32, false, timeout)
		if e.OK {
			ok++
			sum += e.RTT
		} else {
			lost++
		}
	}
	r.IP = ips[0].String()
	r.LossPct = 100 * float64(lost) / 3
	if ok == 0 {
		r.Status, r.Kind, r.Detail = StatusFail, KindTimeout, "no ping replies"
		return r
	}
	r.Ms = Ms(sum / time.Duration(ok))
	r.Status = StatusOK
	r.Detail = fmt.Sprintf("ping %.0f ms", r.Ms)
	return grade(r, c)
}

// ---------- Discord voice ----------

// Discord's client picks a voice region by measuring latency to the servers
// listed at this endpoint. If it ever disappears the check reports "unknown"
// instead of failing.
var discordLatencyURL = "https://latency.discord.media/rtc"

type discordRegion struct {
	Region string   `json:"region"`
	IPs    []string `json:"ips"`
}

func fetchDiscordRegions(timeout time.Duration) ([]discordRegion, error) {
	client := &http.Client{Timeout: timeout}
	req, _ := http.NewRequest("GET", discordLatencyURL, nil)
	req.Header.Set("User-Agent", UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var regs []discordRegion
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&regs); err != nil {
		return nil, err
	}
	return regs, nil
}

func runDiscordVoice(c AppCheck, r AppResult, timeout time.Duration) AppResult {
	r.Step = "udp"
	regs, err := fetchDiscordRegions(timeout + 3*time.Second)
	if err != nil || len(regs) == 0 {
		if err != nil && (Classify(err) == KindReset || Classify(err) == KindCert) {
			r.Status, r.Kind = StatusBlocked, Classify(err)
			r.Detail = "Discord's voice server list is being blocked by the network"
			return r
		}
		r.Status, r.Detail = StatusOK, "voice server list unavailable; relying on the UDP voice test"
		r.Ms = 0
		return r
	}
	type res struct {
		region string
		ms     float64
		loss   float64
	}
	var results []res
	for i, reg := range regs {
		if i >= 4 || len(reg.IPs) == 0 {
			break
		}
		ip := net.ParseIP(reg.IPs[0])
		if ip == nil {
			continue
		}
		ok, lost := 0, 0
		var sum time.Duration
		for k := 0; k < 3; k++ {
			e := win.Echo(ip, 0, 32, false, timeout)
			if e.OK {
				ok++
				sum += e.RTT
			} else {
				lost++
			}
		}
		rr := res{region: reg.Region, loss: 100 * float64(lost) / 3, ms: math.Inf(1)}
		if ok > 0 {
			rr.ms = Ms(sum / time.Duration(ok))
		}
		results = append(results, rr)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].ms < results[j].ms })
	if len(results) == 0 || math.IsInf(results[0].ms, 1) {
		r.Status, r.Kind = StatusFail, KindTimeout
		r.Detail = "none of Discord's nearest voice servers answer — voice will be stuck on \"RTC Connecting\""
		return r
	}
	best := results[0]
	r.Ms, r.LossPct = best.ms, best.loss
	r.Status = StatusOK
	r.Detail = fmt.Sprintf("best voice region %s: %.0f ms", best.region, best.ms)
	if best.loss > 0 {
		r.Status = StatusSlow
		r.Detail += fmt.Sprintf(", %.0f%% loss", best.loss)
	}
	return grade(r, c)
}

// ---------- status pages ----------

// StatusPage is the public status of an online service (Atlassian Statuspage format).
type StatusPage struct {
	Indicator   string   `json:"indicator"` // none | minor | major | critical | unknown
	Description string   `json:"description"`
	Degraded    []string `json:"degraded,omitempty"` // components not operational
	Incident    string   `json:"incident,omitempty"`
	CheckedAt   int64    `json:"checkedAt"`
}

// FetchStatusPage reads <base>/api/v2/summary.json.
func FetchStatusPage(base string, timeout time.Duration) (StatusPage, error) {
	sp := StatusPage{Indicator: "unknown", CheckedAt: time.Now().UnixMilli()}
	client := &http.Client{Timeout: timeout}
	req, _ := http.NewRequest("GET", strings.TrimSuffix(base, "/")+"/api/v2/summary.json", nil)
	req.Header.Set("User-Agent", UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return sp, err
	}
	defer resp.Body.Close()
	var body struct {
		Status struct {
			Indicator   string `json:"indicator"`
			Description string `json:"description"`
		} `json:"status"`
		Components []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Group  bool   `json:"group"`
		} `json:"components"`
		Incidents []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"incidents"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return sp, err
	}
	sp.Indicator, sp.Description = body.Status.Indicator, body.Status.Description
	for _, c := range body.Components {
		if !c.Group && c.Status != "operational" && c.Status != "" {
			sp.Degraded = append(sp.Degraded, c.Name+" ("+strings.ReplaceAll(c.Status, "_", " ")+")")
		}
	}
	for _, in := range body.Incidents {
		if in.Status != "resolved" && in.Status != "postmortem" {
			sp.Incident = in.Name
			break
		}
	}
	return sp, nil
}
