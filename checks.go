package main

import (
	"fmt"
	"net"
	"runtime"
	"strings"
	"time"

	"github.com/luvariox/network-warden/internal/geo"
	"github.com/luvariox/network-warden/internal/probe"
	"github.com/luvariox/network-warden/internal/store"
	"github.com/luvariox/network-warden/internal/trace"
	"github.com/luvariox/network-warden/internal/win"
)

// ChecksView holds results of the "is it this PC?" and Wi-Fi checks.
type ChecksView struct {
	WiFi          win.WiFiInfo        `json:"wifi"`
	Location      win.LocationConsent `json:"location"`
	WiFiCrowding  string              `json:"wifiCrowding,omitempty"`
	ThisPC        []PCFinding         `json:"thisPc"`
	IPv6Parity    string              `json:"ipv6Parity,omitempty"`
	LastSignalLow int64               `json:"lastSignalLow,omitempty"`
}

// PCFinding is one observation about the local machine.
type PCFinding struct {
	ID     string `json:"id"`
	Level  string `json:"level"` // ok | warn | info
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

func (e *Engine) refreshAdapter() {
	a := win.ReadAdapter()
	now := time.Now()
	e.mu.Lock()
	prev, prevAt := e.prevAdapter, e.prevAdAt
	v := AdapterView{AdapterInfo: a, LinkChanges: e.adapter.LinkChanges}
	if prev.Found && a.Found && prev.IfIndex == a.IfIndex && !prevAt.IsZero() {
		dt := now.Sub(prevAt).Seconds()
		if dt > 0 && a.InOctets >= prev.InOctets && a.OutOctets >= prev.OutOctets {
			v.RxMbps = float64(a.InOctets-prev.InOctets) * 8 / dt / 1e6
			v.TxMbps = float64(a.OutOctets-prev.OutOctets) * 8 / dt / 1e6
		}
	}
	sum := a.InErrors + a.OutErrors + a.InDiscards
	e.errHist = append(e.errHist, errPoint{now, sum})
	for len(e.errHist) > 0 && now.Sub(e.errHist[0].t) > 70*time.Second {
		e.errHist = e.errHist[1:]
	}
	if len(e.errHist) > 1 && e.errHist[0].sum <= sum {
		if span := now.Sub(e.errHist[0].t).Minutes(); span > 0.25 {
			v.ErrPerMin = float64(sum-e.errHist[0].sum) / span
		}
	}
	gwChanged := prev.Found && prev.Gateway != a.Gateway
	dnsChanged := prev.Found && strings.Join(prev.DNS, ",") != strings.Join(a.DNS, ",")
	needSync := !prev.Found || gwChanged || dnsChanged
	link := "Ethernet"
	if a.Kind != "" {
		link = a.Kind
	}
	var evs []store.Event
	if prev.Found {
		switch {
		case prev.Up && !a.Up:
			v.LinkChanges++
			evs = append(evs, store.Event{Level: "bad", Kind: "change", Layer: "link", Title: link + " connection went DOWN", Detail: a.Name + " lost its connection (cable, Wi-Fi or router)."})
		case !prev.Up && a.Up:
			v.LinkChanges++
			evs = append(evs, store.Event{Level: "ok", Kind: "change", Layer: "link", Title: link + " connection is back UP", Detail: fmt.Sprintf("%s reconnected at %.0f Mbps.", a.Name, a.LinkMbps)})
		case a.Up && a.Kind == "Ethernet" && prev.LinkMbps != a.LinkMbps && prev.LinkMbps > 0 && a.LinkMbps > 0:
			lvl := "info"
			if a.LinkMbps < prev.LinkMbps {
				lvl = "warn"
			}
			evs = append(evs, store.Event{Level: lvl, Kind: "change", Layer: "link", Title: fmt.Sprintf("Link speed changed %.0f → %.0f Mbps", prev.LinkMbps, a.LinkMbps), Detail: "A drop to 100 or 10 Mbps usually means a damaged cable or bad port."})
		}
		if gwChanged {
			evs = append(evs, store.Event{Level: "info", Kind: "change", Layer: "lan", Title: "Router/gateway changed", Detail: fmt.Sprintf("%s → %s (different network?)", orDash(prev.Gateway), orDash(a.Gateway))})
		}
		if prev.VPN != a.VPN {
			if a.VPN {
				evs = append(evs, store.Event{Level: "info", Kind: "change", Layer: "link", Title: "Traffic now goes through a VPN/tunnel", Detail: a.Description})
			} else {
				evs = append(evs, store.Event{Level: "info", Kind: "change", Layer: "link", Title: "VPN/tunnel no longer in use", Detail: "Now using " + a.Name})
			}
		}
	}
	e.adapter = v
	e.prevAdapter, e.prevAdAt = a, now
	if needSync {
		e.syncTargetsLocked()
	}
	e.mu.Unlock()
	for _, ev := range evs {
		e.addEvent(ev)
		if ev.Level == "warn" {
			e.maybeNotify("linkspeed", "local", ev.Title, ev.Detail, ev.Level)
		}
	}
	if gwChanged || (prev.Found && prev.IfIndex != a.IfIndex) {
		go func() {
			e.checkWiFi()
			e.updateIdentity()
			e.runNow("publicip")
			e.runNow("captive")
			e.metered()
		}()
	}
}

func (e *Engine) metered() {
	m := win.ConnectionCost()
	e.mu.Lock()
	e.net.Metered = m
	e.mu.Unlock()
}

func (e *Engine) checkWiFi() {
	e.mu.RLock()
	kind := e.adapter.Kind
	prevSSID := e.wifi.SSID
	prevBSSID := e.wifi.BSSID
	e.mu.RUnlock()
	w := win.ReadWiFi(true)
	loc := win.ReadLocationConsent()
	crowd := ""
	if w.Connected && !w.LocationBlocked && w.Channel > 0 {
		same, strong := 0, 0
		for _, n := range w.Neighbours {
			if n.Channel == w.Channel || (w.BandGHz == 2.4 && absInt(n.Channel-w.Channel) < 5 && n.BandGHz == 2.4) {
				same++
				if n.RSSI > -70 {
					strong++
				}
			}
		}
		if strong >= 3 || same >= 6 {
			crowd = fmt.Sprintf("%d other networks share or overlap channel %d (%d of them strong). Switching your router to a quieter channel", same, w.Channel, strong)
			if w.BandGHz == 2.4 {
				crowd += " or to 5 GHz"
			}
			crowd += " may reduce lag spikes."
		}
	}
	e.mu.Lock()
	e.wifi = w
	e.checks.WiFi = w
	e.checks.Location = loc
	e.checks.WiFiCrowding = crowd
	low := w.Connected && w.SignalPct > 0 && w.SignalPct < 40
	if low {
		e.checks.LastSignalLow = time.Now().UnixMilli()
	}
	e.mu.Unlock()
	if kind == "Wi-Fi" && w.Connected && prevBSSID != "" && w.BSSID != "" && w.BSSID != prevBSSID && w.SSID == prevSSID {
		e.addEvent(store.Event{Level: "info", Kind: "change", Layer: "wifi", Title: "Wi-Fi roamed to another access point", Detail: fmt.Sprintf("%s: %s → %s. A short drop during roaming is normal.", w.SSID, prevBSSID, w.BSSID)})
	}
	if prevSSID != w.SSID && w.SSID != "" {
		go e.updateIdentity()
	}
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func (e *Engine) checkIPv6() {
	e.mu.RLock()
	hasAddr := len(e.adapter.IPv6Global) > 0
	e.mu.RUnlock()
	status, note := "", ""
	parity := ""
	e.usage.Add("checks", 2000)
	if !hasAddr {
		status, note = "not offered", "No public IPv6 address on this connection. Not a problem — everything works over IPv4."
	} else {
		ok := 0
		var v6, v4 []float64
		for _, h := range [][2]string{{"2606:4700:4700::1111", "1.1.1.1"}, {"2001:4860:4860::8888", "8.8.8.8"}} {
			if d, err := probe.TCP(net.ParseIP(h[0]), 443, 3*time.Second, false); err == nil {
				ok++
				v6 = append(v6, probe.Ms(d))
				if d4, err := probe.TCP(net.ParseIP(h[1]), 443, 3*time.Second, false); err == nil {
					v4 = append(v4, probe.Ms(d4))
				}
			}
		}
		switch {
		case ok == 0:
			status, note = "broken", "This PC has an IPv6 address but IPv6 traffic doesn't get out. Apps may stall for seconds before falling back to IPv4. Fix at the router/ISP or disable IPv6 on the adapter."
		default:
			status, note = "working", "IPv6 connectivity is working."
			if len(v4) > 0 && len(v6) > 0 && v6[0] > v4[0]*1.5+20 {
				parity = fmt.Sprintf("IPv6 is much slower than IPv4 (%.0f ms vs %.0f ms to the same server). Apps prefer IPv6, so this slows them down.", v6[0], v4[0])
			}
		}
	}
	e.mu.Lock()
	prev := e.net.IPv6
	e.net.IPv6, e.net.IPv6Note = status, note
	e.checks.IPv6Parity = parity
	e.mu.Unlock()
	if prev != "" && prev != status && (status == "broken" || prev == "broken") {
		lvl := "warn"
		if status != "broken" {
			lvl = "ok"
		}
		e.addEvent(store.Event{Level: lvl, Kind: "change", Layer: "isp", Title: "IPv6 is now " + status, Detail: note})
	}
	e.trackIPv6Prefix()
}

// ipv6Prefix returns the /64 network shared by this PC's global IPv6 addresses.
// Windows makes new "temporary" addresses every day for privacy, but they all
// sit in the /64 the ISP delegated to the router; only that prefix is tracked.
func ipv6Prefix(addrs []string) string {
	for _, a := range addrs {
		ip := net.ParseIP(strings.SplitN(a, "/", 2)[0])
		if ip == nil || ip.To4() != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			continue
		}
		return (&net.IPNet{IP: ip.Mask(net.CIDRMask(64, 128)), Mask: net.CIDRMask(64, 128)}).String()
	}
	return ""
}

// trackIPv6Prefix notes when the ISP hands out a new IPv6 prefix (a "dynamic"
// IPv6 plan). Remembered per network across restarts.
func (e *Engine) trackIPv6Prefix() {
	e.mu.RLock()
	key, p := e.net.Key, ipv6Prefix(e.adapter.IPv6Global)
	e.mu.RUnlock()
	if key == "" || p == "" {
		return
	}
	mk := "ipv6_prefix:" + key
	prev := e.store.GetMeta(mk)
	if prev == p {
		return
	}
	e.store.SetMeta(mk, p)
	if prev != "" {
		e.addEvent(store.Event{Level: "info", Kind: "change", Layer: "isp", Title: "IPv6 prefix changed",
			Detail: prev + " → " + p + " (your ISP gave your router a new IPv6 range, so your IPv6 addresses changed)"})
	}
}

// checkCaptive detects hotel/café login pages that intercept traffic.
func (e *Engine) checkCaptive() {
	r, err := probe.HTTP("http://connectivitycheck.gstatic.com/generate_204", 6*time.Second, probe.HTTPOptions{KeepBody: 512})
	e.usage.Add("checks", 1500)
	status, note := "none", ""
	switch {
	case err != nil:
		status = "unknown"
	case r.Status == 204:
	case r.Status >= 300 && r.Status < 400, r.Status == 200 && len(r.Body) > 0:
		status = "detected"
		note = "Web requests are being redirected to a login or ad page (a captive portal). Open any website in a browser to sign in. Until then most apps won't work."
	default:
		status = "unknown"
	}
	e.mu.Lock()
	prev := e.net.Captive
	e.net.Captive, e.net.CaptiveNt = status, note
	e.mu.Unlock()
	if status == "detected" && prev != "detected" {
		e.addEvent(store.Event{Level: "warn", Kind: "change", Layer: "web", Title: "Login page detected (captive portal)", Detail: note})
		e.maybeNotify("captive", "local", "Network needs you to sign in", note, "warn")
	} else if prev == "detected" && status == "none" {
		e.addEvent(store.Event{Level: "ok", Kind: "change", Layer: "web", Title: "Captive portal gone — internet unlocked"})
	}
}

func (e *Engine) checkNAT() {
	e.mu.RLock()
	local := append([]string(nil), e.adapter.IPv4...)
	e.mu.RUnlock()
	n := probe.DetectNAT(local)
	e.usage.Add("checks", 500)
	e.mu.Lock()
	prev := e.net.NAT
	if n.CGNAT == "unknown" || n.CGNAT == "" {
		n.CGNAT, n.CGNATNote = prev.CGNAT, prev.CGNATNote
	}
	e.net.NAT = n
	e.mu.Unlock()
	if prev.Checked && prev.Type != n.Type {
		e.addEvent(store.Event{Level: "info", Kind: "change", Layer: "isp", Title: "NAT type changed: " + n.Type, Detail: n.Detail})
	}
}

func (e *Engine) checkMTU() {
	dst := net.IPv4(1, 1, 1, 1)
	if !win.Echo(dst, 0, 32, false, 2*time.Second).OK {
		return
	}
	ok := func(size int) bool {
		for i := 0; i < 2; i++ {
			if win.Echo(dst, 0, size, true, 2*time.Second).OK {
				return true
			}
		}
		return false
	}
	mtu, note := 0, ""
	if ok(1472) {
		mtu, note = 1500, "Full 1500-byte packets pass. No fragmentation problems."
	} else {
		lo, hi := 1000, 1472
		for lo < hi {
			mid := (lo + hi + 1) / 2
			if ok(mid) {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		mtu = lo + 28
		switch {
		case mtu >= 1480:
			note = fmt.Sprintf("Path MTU %d (typical for PPPoE fibre). Fine.", mtu)
		case mtu >= 1400:
			note = fmt.Sprintf("Path MTU %d — a tunnel or VPN in the path. Usually fine.", mtu)
		default:
			note = fmt.Sprintf("Path MTU only %d — may cause some sites, VPNs or uploads to hang. Check the router's MTU setting or ask your ISP.", mtu)
		}
	}
	e.usage.Add("checks", 30000)
	e.mu.Lock()
	prev := e.net.MTU
	e.net.MTU, e.net.MTUNote = mtu, note
	e.mu.Unlock()
	if prev != 0 && prev != mtu {
		e.addEvent(store.Event{Level: "info", Kind: "change", Layer: "isp", Title: fmt.Sprintf("Path MTU changed %d → %d", prev, mtu), Detail: note})
	}
}

func (e *Engine) checkHijack() {
	e.mu.RLock()
	servers := append([]string(nil), e.adapter.DNS...)
	e.mu.RUnlock()
	if len(servers) == 0 {
		return
	}
	name := "nw-" + probe.RandomLabel(12) + ".example.com"
	status, note := "clean", "Your DNS correctly says non-existent sites don't exist."
	answered := false
	for _, s := range servers {
		r, err := probe.DNS(s, name, 1, 3*time.Second)
		if err != nil {
			continue
		}
		answered = true
		if r.Rcode == 0 && len(r.IPs) > 0 {
			status = "hijacking"
			note = fmt.Sprintf("DNS server %s returned %s for a non-existent name. Your ISP redirects typos to its own pages — harmless for browsing but can break some apps. Consider 1.1.1.1 or 8.8.8.8.", s, r.IPs[0])
			break
		}
	}
	if !answered {
		return
	}
	e.mu.Lock()
	prev := e.net.Hijack
	e.net.Hijack, e.net.HijackNt = status, note
	e.mu.Unlock()
	if prev != "" && prev != status {
		e.addEvent(store.Event{Level: "warn", Kind: "change", Layer: "dns", Title: "DNS behaviour changed: " + status, Detail: note})
	}
}

// checkDoH verifies encrypted DNS works (some networks block it) and compares the
// answers with the normal DNS to spot tampering.
func (e *Engine) checkDoH() {
	name := probe.DNSNames[time.Now().Minute()%len(probe.DNSNames)]
	r, err := probe.DoH(name, "A")
	e.usage.Add("checks", 6000)
	status, note := "working", ""
	switch {
	case err != nil && probe.Classify(err) == probe.KindReset:
		status, note = "blocked", "Encrypted DNS (DNS-over-HTTPS) is being cut off by the network. Browsers with secure DNS on may fail to load sites."
	case err != nil:
		status, note = "failing", "Encrypted DNS (DNS-over-HTTPS) didn't answer: "+probe.ShortErr(err)
	default:
		note = fmt.Sprintf("Encrypted DNS works (%s in %s).", name, probe.FmtDur(r.RTT))
	}
	// DoT (port 853) reachability
	if d, err := probe.TCP(net.IPv4(1, 1, 1, 1), 853, 3*time.Second, false); err == nil {
		note += fmt.Sprintf(" DNS-over-TLS port 853 open (%s).", probe.FmtDur(d))
	} else {
		note += " DNS-over-TLS (port 853) is blocked — Android \"Private DNS\" won't work on this network."
	}
	e.mu.Lock()
	prev := e.net.DoH
	e.net.DoH, e.net.DoHNote = status, note
	e.mu.Unlock()
	if prev != "" && prev != status && status != "working" {
		e.addEvent(store.Event{Level: "warn", Kind: "change", Layer: "dns", Title: "Encrypted DNS " + status, Detail: note})
	}
}

func (e *Engine) discoverISPHop() {
	t := trace.Run(net.IPv4(1, 1, 1, 1), 10, 1, time.Second)
	e.usage.Add("checks", 3000)
	hop := ""
	for i, h := range t.Hops {
		if i == 0 || h.IP == "" {
			continue
		}
		ip := net.ParseIP(h.IP)
		if !win.IsPrivateOrCGNAT(ip) && h.IP != "1.1.1.1" {
			if win.Echo(ip, 0, 32, false, time.Second).OK {
				hop = h.IP
				break
			}
		}
	}
	cg, note := trace.CGNAT(t)
	e.mu.Lock()
	if hop != "" {
		e.net.ISPHop = hop
	}
	if e.net.NAT.CGNAT != "yes" {
		e.net.NAT.CGNAT, e.net.NAT.CGNATNote = cg, note
	}
	e.syncTargetsLocked()
	e.mu.Unlock()
}

// checkThisPC looks for local causes: heavy traffic from this PC, high CPU (slow
// probes), weak Wi-Fi, power saving, VPN.
func (e *Engine) checkThisPC() {
	e.mu.RLock()
	a := e.adapter
	w := e.wifi
	e.mu.RUnlock()
	var f []PCFinding
	if a.RxMbps+a.TxMbps > 20 {
		f = append(f, PCFinding{"traffic", "warn", fmt.Sprintf("This PC is busy: %.0f↓ / %.0f↑ Mbps", a.RxMbps, a.TxMbps),
			"Downloads, cloud sync, game updates or streaming on this PC can cause lag for everything else. See the Connections page to find which app."})
	}
	if a.Kind == "Wi-Fi" && w.Connected && w.SignalPct > 0 && w.SignalPct < 40 {
		f = append(f, PCFinding{"signal", "warn", fmt.Sprintf("Weak Wi-Fi signal (%d%%)", w.SignalPct), "Move closer to the router, remove obstacles, or use 5 GHz/cable. Weak signal causes loss and lag spikes that look like ISP problems."})
	}
	if a.Kind == "Wi-Fi" && w.Connected && w.BandGHz == 2.4 {
		f = append(f, PCFinding{"band", "info", "Connected on 2.4 GHz", "2.4 GHz reaches further but is slower and more crowded. If your router offers 5 GHz and you're close to it, use that."})
	}
	if a.VPN {
		f = append(f, PCFinding{"vpn", "info", "VPN in use", "All measurements go through the VPN, so they show the VPN's quality, not your ISP's."})
	}
	if a.ErrPerMin >= 1 {
		f = append(f, PCFinding{"errors", "warn", fmt.Sprintf("%.0f network adapter errors per minute", a.ErrPerMin), "Usually a damaged cable, a bad port, or an outdated network driver."})
	}
	if n := runtime.NumGoroutine(); n > 2000 {
		f = append(f, PCFinding{"self", "info", "Network Warden is very busy", fmt.Sprintf("%d tasks running; consider a lighter preset.", n)})
	}
	e.mu.Lock()
	e.checks.ThisPC = f
	e.mu.Unlock()
}

// discoverCountry finds in-country targets (ISP servers, other ISPs, gateways).
func (e *Engine) discoverCountry() {
	e.mu.RLock()
	cc, asn, isp := e.net.Country, e.net.ASN, e.net.ISP
	gw := e.net.Glossary
	e.mu.RUnlock()
	if cc == "" || asn == "" {
		e.mu.Lock()
		e.lastRun["country"] = time.Now().Add(-24*time.Hour + 2*time.Minute) // retry soon
		e.mu.Unlock()
		return
	}
	found, err := geo.DiscoverCountry(cc, asn, isp, 12)
	e.usage.Add("checks", 200000)
	if err != nil {
		e.addEvent(store.Event{Level: "info", Kind: "change", Layer: "other", Title: "Couldn't look up in-country servers", Detail: err.Error() + ". Will try again later."})
	}
	var out []Target
	for _, d := range found {
		g := "domestic"
		if d.Group == "isp" {
			g = "isp"
		}
		out = append(out, Target{ID: d.ID, Name: d.Name, Group: g, Method: d.Method, Host: d.Host, Port: d.Port, Enabled: true, Auto: true, Note: "Found automatically (" + d.Source + ")"})
	}
	// international gateways from upstream networks seen on traceroutes
	if ups, err := geo.Upstreams(asn); err == nil {
		for i := range ups {
			if i < 6 {
				ups[i].Name = geo.Name(ups[i].ASN)
			}
		}
		var hops [][2]string
		for _, r := range e.recentTraceHops() {
			hops = append(hops, r)
		}
		for _, d := range geo.UpstreamTargets(ups, hops, gw) {
			out = append(out, Target{ID: d.ID, Name: d.Name, Group: "upstream", Method: "icmp", Host: d.Host, Enabled: true, Auto: true, Note: "Your ISP's upstream network AS" + d.ASN})
		}
	}
	e.mu.Lock()
	e.discovered = out
	e.syncTargetsLocked()
	e.mu.Unlock()
}

func (e *Engine) refreshSteam() {
	pops, err := fetchSteamPops()
	if err != nil {
		return
	}
	e.mu.Lock()
	changed := false
	for i := range e.cfg.Targets {
		t := &e.cfg.Targets[i]
		if t.SteamPop == "" {
			continue
		}
		if ip, ok := pops[t.SteamPop]; ok && ip != t.Host {
			t.Host = ip
			changed = true
		}
	}
	var c *Config
	if changed {
		c = e.cfg.clone()
		e.syncTargetsLocked()
	}
	e.mu.Unlock()
	if changed {
		saveConfig(e.cfgPath, c)
	}
}
