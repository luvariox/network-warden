package geo

// Address-range lists used to tell, on this PC, where traffic goes: inside your
// ISP, elsewhere in your country, or abroad. They're downloaded per ISP and per
// country (RIPEstat), so no individual destination is ever looked up online.

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
)

// PrefixSet answers "is this address in any of these ranges?" quickly.
type PrefixSet struct {
	ranges [][2][16]byte // sorted, merged [start, end]
}

// NewPrefixSet builds a set from CIDR strings; bad entries are skipped.
func NewPrefixSet(cidrs []string) *PrefixSet {
	var rs [][2][16]byte
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil {
			continue
		}
		var lo, hi [16]byte
		ip := n.IP.To16()
		mask := n.Mask
		if len(mask) == 4 {
			mask = append(net.CIDRMask(96, 128)[:12:12], mask...)
		}
		for i := 0; i < 16; i++ {
			lo[i] = ip[i] & mask[i]
			hi[i] = lo[i] | ^mask[i]
		}
		rs = append(rs, [2][16]byte{lo, hi})
	}
	sort.Slice(rs, func(i, j int) bool { return bytes.Compare(rs[i][0][:], rs[j][0][:]) < 0 })
	var merged [][2][16]byte
	for _, r := range rs {
		if n := len(merged); n > 0 && bytes.Compare(r[0][:], merged[n-1][1][:]) <= 0 {
			if bytes.Compare(r[1][:], merged[n-1][1][:]) > 0 {
				merged[n-1][1] = r[1]
			}
			continue
		}
		merged = append(merged, r)
	}
	return &PrefixSet{ranges: merged}
}

// Len is the number of merged ranges.
func (p *PrefixSet) Len() int {
	if p == nil {
		return 0
	}
	return len(p.ranges)
}

// Contains reports whether ip is in the set.
func (p *PrefixSet) Contains(ip net.IP) bool {
	if p == nil || len(p.ranges) == 0 {
		return false
	}
	v := ip.To16()
	if v == nil {
		return false
	}
	i := sort.Search(len(p.ranges), func(i int) bool { return bytes.Compare(p.ranges[i][1][:], v) >= 0 })
	return i < len(p.ranges) && bytes.Compare(p.ranges[i][0][:], v) <= 0
}

// AnnouncedPrefixes lists the address ranges a network (AS) announces.
func AnnouncedPrefixes(asn string) ([]string, error) {
	asn = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(asn)), "AS")
	if asn == "" {
		return nil, fmt.Errorf("no network number")
	}
	var body struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := getJSON("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS"+url.QueryEscape(asn), &body); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(body.Data.Prefixes))
	for _, p := range body.Data.Prefixes {
		out = append(out, p.Prefix)
	}
	return out, nil
}

// CountryPrefixes lists the address ranges registered to a country.
func CountryPrefixes(cc string) ([]string, error) {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 {
		return nil, fmt.Errorf("bad country code %q", cc)
	}
	var body struct {
		Data struct {
			Resources struct {
				IPv4 []string `json:"ipv4"`
				IPv6 []string `json:"ipv6"`
			} `json:"resources"`
		} `json:"data"`
	}
	if err := getJSON("https://stat.ripe.net/data/country-resource-list/data.json?v4_format=prefix&resource="+url.QueryEscape(cc), &body); err != nil {
		return nil, err
	}
	return append(body.Data.Resources.IPv4, body.Data.Resources.IPv6...), nil
}
