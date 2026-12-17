package main

// Network identity. A "network" is the combination of the internet provider (ASN of
// the public IP) and the local router (its MAC address), so the office and home are
// different networks even when they use the same ISP, and moving between Wi-Fi
// networks of different providers is noticed. The display name follows the user's
// suggestion: "ISP · Wi-Fi name" (or "ISP · router" on cable/without location access).

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/luvariox/network-warden/internal/geo"
	"github.com/luvariox/network-warden/internal/probe"
	"github.com/luvariox/network-warden/internal/store"
	"github.com/luvariox/network-warden/internal/trace"
	"github.com/luvariox/network-warden/internal/win"
)

// NetState is what we know about the current network.
type NetState struct {
	Key        string        `json:"key"`
	Name       string        `json:"name"`
	AutoName   string        `json:"autoName"`
	Kind       string        `json:"kind"`
	ISP        string        `json:"isp"`
	ASN        string        `json:"asn"`
	ASName     string        `json:"asName"`
	Country    string        `json:"country"`
	CountryNm  string        `json:"countryName"`
	Glossary   geo.Glossary  `json:"glossary"`
	PublicIP   string        `json:"publicIp"`
	Colo       string        `json:"colo"`
	Loc        string        `json:"loc"`
	GatewayMAC string        `json:"gatewayMac"`
	SSID       string        `json:"ssid,omitempty"`
	IPv6       string        `json:"ipv6"`
	IPv6Note   string        `json:"ipv6Note"`
	NAT        probe.NATInfo `json:"nat"`
	MTU        int           `json:"mtu"`
	MTUNote    string        `json:"mtuNote"`
	Hijack     string        `json:"dnsHijack"`
	HijackNt   string        `json:"dnsHijackNote"`
	Captive    string        `json:"captive"` // none | detected | unknown
	CaptiveNt  string        `json:"captiveNote,omitempty"`
	DoH        string        `json:"doh"`
	DoHNote    string        `json:"dohNote"`
	ISPHop     string        `json:"ispHop"`
	Metered    string        `json:"metered"`
	CheckedAt  int64         `json:"checkedAt"`
}

// NetworkProfile is what's stored per network for history pages.
type NetworkProfile struct {
	Key        string `json:"key"`
	Name       string `json:"name"`
	ISP        string `json:"isp"`
	ASN        string `json:"asn"`
	Country    string `json:"country"`
	SSID       string `json:"ssid,omitempty"`
	GatewayMAC string `json:"gatewayMac,omitempty"`
	Legacy     bool   `json:"legacy,omitempty"`
}

// NetworkKey builds the identity key: "AS<asn>/<gateway mac>".
func NetworkKey(asn, gwMAC string) string {
	a := "AS?"
	if asn != "" {
		a = "AS" + asn
	}
	m := strings.ToLower(strings.ReplaceAll(gwMAC, ":", ""))
	if m == "" {
		m = "nogw"
	}
	return a + "/" + m
}

// NetworkDisplayName makes "AmberIT · HomeWiFi" style names.
func NetworkDisplayName(isp, ssid, gwMAC, vendor string) string {
	if isp == "" {
		isp = "Unknown ISP"
	}
	second := ssid
	if second == "" {
		switch {
		case vendor != "":
			second = vendor + " router"
		case gwMAC != "":
			second = "router " + strings.ToUpper(strings.ReplaceAll(gwMAC, ":", "")[max(0, len(strings.ReplaceAll(gwMAC, ":", ""))-4):])
		default:
			second = "no router"
		}
	}
	return isp + " · " + second
}

func (e *Engine) netKey() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.net.Key
}

func (e *Engine) netName() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.net.Name
}

// gatewayMAC finds the router's hardware address via the ARP cache or an ARP request.
func gatewayMAC(gw string) string {
	ip := net.ParseIP(gw)
	if ip == nil || ip.To4() == nil {
		return ""
	}
	if ns, err := win.Neighbours(); err == nil {
		for _, n := range ns {
			if n.IP == gw {
				return n.MAC
			}
		}
	}
	if m, err := win.ResolveMAC(ip); err == nil {
		return m
	}
	return ""
}

// updateIdentity recomputes the network key after the public IP, gateway or Wi-Fi changed.
func (e *Engine) updateIdentity() {
	e.mu.RLock()
	gw := e.adapter.Gateway
	prevMAC := e.net.GatewayMAC
	e.mu.RUnlock()
	mac := prevMAC
	if gw != "" {
		if m := gatewayMAC(gw); m != "" {
			mac = m
		}
	} else {
		mac = ""
	}
	e.mu.Lock()
	prev := e.net
	e.net.GatewayMAC = mac
	e.net.SSID = e.wifi.SSID
	key := NetworkKey(e.net.ASN, mac)
	isp := e.net.ISP
	vendor := vendorFor(mac)
	e.net.AutoName = NetworkDisplayName(isp, e.net.SSID, mac, vendor)
	prefs := e.cfg.netPrefs(key)
	e.net.Name = e.net.AutoName
	if prefs.Name != "" {
		e.net.Name = prefs.Name
	}
	e.net.Kind = prefs.Kind
	changed := prev.Key != "" && prev.Key != key && e.net.ASN != ""
	first := prev.Key == "" || (strings.HasPrefix(prev.Key, "AS?") && e.net.ASN != "")
	if e.net.ASN == "" && prev.Key != "" && !strings.HasPrefix(prev.Key, "AS?") && mac == prev.GatewayMAC {
		key = prev.Key // public IP lookup failed (offline): keep the known network
	}
	e.net.Key = key
	cur := e.net
	if changed || first {
		e.loadBaselinesLocked(key)
	}
	e.mu.Unlock()
	if cur.ASN != "" {
		e.store.SaveNetwork(key, NetworkProfile{Key: key, Name: cur.Name, ISP: cur.ISP, ASN: cur.ASN, Country: cur.Country, SSID: cur.SSID, GatewayMAC: mac})
	}
	if changed {
		e.addEvent(store.Event{Level: "info", Kind: "change", Layer: "other", Title: "Switched network: " + prev.Name + " → " + cur.Name,
			Detail: fmt.Sprintf("Public IP %s (AS%s %s)", cur.PublicIP, cur.ASN, cur.ASName), Network: key})
		e.maybeNotify("net", "changes", "Network changed", prev.Name+" → "+cur.Name, "info")
		e.mu.Lock()
		e.discovered = nil
		e.mtrs = map[string]*trace.MTR{}
		e.mu.Unlock()
		e.runNow("country")
		e.runNow("nat")
		e.runNow("isphop")
		e.lanNetworkChanged()
	}
}

func (e *Engine) checkPublicIP() {
	t, err := probe.Trace("https://www.cloudflare.com/cdn-cgi/trace", 8*time.Second)
	if err != nil {
		t, err = probe.Trace("https://1.1.1.1/cdn-cgi/trace", 8*time.Second)
	}
	e.usage.Add("checks", 3000)
	if err != nil {
		e.updateIdentity()
		return
	}
	asn := geo.Lookup(net.ParseIP(t.IP))
	e.mu.Lock()
	prev := e.net
	e.net.PublicIP, e.net.Colo, e.net.Loc = t.IP, t.Colo, t.Loc
	e.net.CheckedAt = time.Now().UnixMilli()
	if asn.ASN != "" {
		e.net.ASN, e.net.ASName, e.net.ISP = asn.ASN, asn.Name, geo.ShortOrgName(asn.Name)
	}
	cc := t.Loc
	if cc == "" {
		cc = asn.Country
	}
	if e.cfg.CountryOverride != "" {
		cc = e.cfg.CountryOverride
	}
	e.net.Country, e.net.CountryNm, e.net.Glossary = cc, geo.CountryName(cc), geo.GlossaryFor(cc)
	cur := e.net
	e.mu.Unlock()
	e.updateIdentity()
	name := e.netName()
	if prev.PublicIP != "" && prev.PublicIP != cur.PublicIP && prev.ASN == cur.ASN {
		e.addEvent(store.Event{Level: "info", Kind: "change", Layer: "isp", Title: "Public IP changed", Detail: prev.PublicIP + " → " + cur.PublicIP + " (router reconnected or ISP reassigned)"})
		e.maybeNotify("ip", "changes", "Public IP changed", prev.PublicIP+" → "+cur.PublicIP, "info")
	}
	if prev.Colo != "" && prev.Colo != cur.Colo && prev.ASN == cur.ASN {
		e.addEvent(store.Event{Level: "warn", Kind: "change", Layer: "isp", Title: "Cloudflare edge changed " + prev.Colo + " → " + cur.Colo,
			Detail: "Your traffic to Cloudflare-hosted sites now enters at " + cur.Colo + ". A move away from a nearby edge usually means slower sites — an ISP peering/routing change."})
		e.maybeNotify("colo", "changes", "Routing change on "+name, "Cloudflare edge "+prev.Colo+" → "+cur.Colo, "warn")
	}
}

// vendorFor names the maker of a network device from its MAC prefix (small built-in
// list of common router brands; the full OUI database is used by network watch).
func vendorFor(mac string) string {
	if v := ouiLookup(mac); v != "" {
		return v
	}
	return ""
}
