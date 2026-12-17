// Package geo answers "who owns this IP address": network (ASN), operator name and
// country, using Team Cymru's free DNS service (no API key, cached), plus
// RIPEstat for routing neighbours and country-level data.
package geo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ASNInfo describes the network an IP belongs to.
type ASNInfo struct {
	ASN     string `json:"asn"`
	Name    string `json:"name"`
	Country string `json:"cc"`
	Prefix  string `json:"prefix,omitempty"`
}

// ShortName trims "AMBERIT-BD-AS - AmberIT Limited, BD" to a friendly operator name.
func (a ASNInfo) ShortName() string { return ShortOrgName(a.Name) }

// ShortOrgName makes registry names readable: "AMBERIT-BD-AS - AmberIT Limited, BD" -> "AmberIT Limited".
func ShortOrgName(n string) string {
	n = strings.TrimSpace(n)
	if i := strings.LastIndex(n, ","); i > 0 && len(n)-i <= 4 {
		n = n[:i] // drop ", BD"
	}
	if i := strings.Index(n, " - "); i > 0 && i+3 < len(n) {
		n = n[i+3:]
	}
	return strings.TrimSpace(n)
}

var cache = struct {
	sync.Mutex
	m map[string]entry
}{m: map[string]entry{}}

type entry struct {
	info ASNInfo
	at   time.Time
}

var names sync.Map

var private = []*net.IPNet{
	mustCIDR("10.0.0.0/8"), mustCIDR("172.16.0.0/12"), mustCIDR("192.168.0.0/16"), mustCIDR("100.64.0.0/10"),
	mustCIDR("127.0.0.0/8"), mustCIDR("169.254.0.0/16"), mustCIDR("fc00::/7"), mustCIDR("fe80::/10"),
}

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// IsPrivate reports addresses with no public owner.
func IsPrivate(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	for _, n := range private {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Lookup returns ASN information for ip (IPv4 and IPv6), cached for 24 hours.
func Lookup(ip net.IP) ASNInfo {
	if IsPrivate(ip) {
		return ASNInfo{}
	}
	key := ip.String()
	cache.Lock()
	if e, ok := cache.m[key]; ok && time.Since(e.at) < 24*time.Hour {
		cache.Unlock()
		return e.info
	}
	cache.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var q string
	if ip4 := ip.To4(); ip4 != nil {
		q = fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", ip4[3], ip4[2], ip4[1], ip4[0])
	} else {
		q = reverseNibbles(ip.To16()) + ".origin6.asn.cymru.com"
	}
	var info ASNInfo
	if txt, err := net.DefaultResolver.LookupTXT(ctx, q); err == nil && len(txt) > 0 {
		info = parseOrigin(txt[0])
	}
	if info.ASN != "" {
		info.Name = asName(ctx, info.ASN)
	}
	cache.Lock()
	if len(cache.m) > 20000 {
		cache.m = map[string]entry{}
	}
	cache.m[key] = entry{info, time.Now()}
	cache.Unlock()
	return info
}

func reverseNibbles(ip net.IP) string {
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i := len(ip) - 1; i >= 0; i-- {
		b.WriteByte(hex[ip[i]&0xf])
		b.WriteByte('.')
		b.WriteByte(hex[ip[i]>>4])
		if i > 0 {
			b.WriteByte('.')
		}
	}
	return b.String()
}

// parseOrigin parses "24342 | 103.4.144.0/22 | BD | apnic | 2013-01-04".
func parseOrigin(s string) ASNInfo {
	f := strings.Split(s, "|")
	var a ASNInfo
	if len(f) >= 3 {
		fs := strings.Fields(strings.TrimSpace(f[0]))
		if len(fs) > 0 {
			a.ASN = fs[0]
		}
		a.Prefix = strings.TrimSpace(f[1])
		a.Country = strings.TrimSpace(f[2])
	}
	return a
}

func asName(ctx context.Context, asn string) string {
	if v, ok := names.Load(asn); ok {
		return v.(string)
	}
	txt, err := net.DefaultResolver.LookupTXT(ctx, "AS"+asn+".asn.cymru.com")
	if err != nil || len(txt) == 0 {
		return ""
	}
	f := strings.Split(txt[0], "|")
	name := strings.TrimSpace(f[len(f)-1])
	names.Store(asn, name)
	return name
}

// ReverseName returns the PTR name for ip, or "".
func ReverseName(ip net.IP) string {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	n, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil || len(n) == 0 {
		return ""
	}
	return strings.TrimSuffix(n[0], ".")
}

// ---------- RIPEstat ----------

var httpClient = &http.Client{Timeout: 15 * time.Second}

func getJSON(url string, v any) error {
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "NetworkWarden/2.0")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(v)
}

// Neighbour is a network adjacent to an AS in the global routing table.
type Neighbour struct {
	ASN   string `json:"asn"`
	Type  string `json:"type"` // left = upstream (closer to the internet core), right = downstream
	Power int    `json:"power"`
	Name  string `json:"name,omitempty"`
	CC    string `json:"cc,omitempty"`
}

// Upstreams returns the networks that carry asn's traffic to the rest of the
// internet (for Bangladesh, these include the IIGs), strongest first.
func Upstreams(asn string) ([]Neighbour, error) {
	var body struct {
		Data struct {
			Neighbours []struct {
				ASN   int    `json:"asn"`
				Type  string `json:"type"`
				Power int    `json:"power"`
			} `json:"neighbours"`
		} `json:"data"`
	}
	if err := getJSON("https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS"+asn, &body); err != nil {
		return nil, err
	}
	var out []Neighbour
	for _, n := range body.Data.Neighbours {
		if n.Type == "left" {
			out = append(out, Neighbour{ASN: fmt.Sprint(n.ASN), Type: n.Type, Power: n.Power})
		}
	}
	sortByPower(out)
	return out, nil
}

func sortByPower(n []Neighbour) {
	for i := 1; i < len(n); i++ {
		for j := i; j > 0 && n[j].Power > n[j-1].Power; j-- {
			n[j], n[j-1] = n[j-1], n[j]
		}
	}
}

// Name returns the registered name of an AS (cached).
func Name(asn string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return asName(ctx, asn)
}

// Cached returns a previous Lookup result without any network traffic.
func Cached(ip net.IP) (ASNInfo, bool) {
	cache.Lock()
	defer cache.Unlock()
	e, ok := cache.m[ip.String()]
	return e.info, ok
}
