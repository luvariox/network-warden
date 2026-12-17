package geo

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Country words used in explanations, so alerts don't assume Bangladesh.
type Glossary struct {
	Country      string `json:"country"`      // "Bangladesh"
	Gateway      string `json:"gateway"`      // what international gateways are called locally
	GatewayShort string `json:"gatewayShort"` // e.g. "IIG"
}

var gatewayTerms = map[string][2]string{
	"BD": {"International Internet Gateway (IIG)", "IIG"},
	"PK": {"international gateway (PTCL/Transworld landing)", "international gateway"},
	"NP": {"international gateway", "international gateway"},
	"LK": {"international gateway", "international gateway"},
	"MM": {"international gateway", "international gateway"},
	"IN": {"international long-distance (ILD) upstream", "ILD upstream"},
}

// GlossaryFor returns local terminology for a country code.
func GlossaryFor(cc string) Glossary {
	g := Glossary{Country: CountryName(cc), Gateway: "international transit provider", GatewayShort: "upstream"}
	if t, ok := gatewayTerms[strings.ToUpper(cc)]; ok {
		g.Gateway, g.GatewayShort = t[0], t[1]
	}
	if g.Country == "" {
		g.Country = "your country"
	}
	return g
}

// Discovered is an automatically found monitoring target.
type Discovered struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Group  string `json:"group"` // isp | domestic | upstream
	Method string `json:"method"`
	Host   string `json:"host"`
	Port   int    `json:"port,omitempty"`
	ASN    string `json:"asn,omitempty"`
	Org    string `json:"org,omitempty"`
	City   string `json:"city,omitempty"`
	Source string `json:"source"` // speedtest | atlas | trace
}

// SpeedtestServer is an entry from the Speedtest.net server directory. Most are
// hosted by ISPs, which makes them good "is this ISP healthy?" targets.
type SpeedtestServer struct {
	ID      string  `json:"id"`
	Host    string  `json:"host"` // host:port
	URL     string  `json:"url"`
	Name    string  `json:"name"` // city
	Country string  `json:"country"`
	CC      string  `json:"cc"`
	Sponsor string  `json:"sponsor"`
	Lat     float64 `json:"lat,string"`
	Lon     float64 `json:"lon,string"`
}

// SpeedtestServers lists Speedtest.net servers matching a search (country name or city).
func SpeedtestServers(search string, limit int) ([]SpeedtestServer, error) {
	var list []SpeedtestServer
	u := "https://www.speedtest.net/api/js/servers?engine=js&https_functional=true&limit=" + strconv.Itoa(limit) + "&search=" + url.QueryEscape(search)
	if err := getJSON(u, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// AtlasAnchor is a RIPE Atlas anchor: a stable server built to be measured.
type AtlasAnchor struct {
	ID      int    `json:"id"`
	FQDN    string `json:"fqdn"`
	IPv4    string `json:"ip_v4"`
	ASv4    int    `json:"as_v4"`
	City    string `json:"city"`
	Country string `json:"country"`
	Company string `json:"company"`
}

// AtlasAnchors returns RIPE Atlas anchors, optionally for one country.
func AtlasAnchors(cc string) ([]AtlasAnchor, error) {
	var out []AtlasAnchor
	next := "https://atlas.ripe.net/api/v2/anchors/?format=json&page_size=500"
	if cc != "" {
		next += "&country=" + url.QueryEscape(strings.ToUpper(cc))
	}
	for page := 0; next != "" && page < 6; page++ {
		var body struct {
			Next    string        `json:"next"`
			Results []AtlasAnchor `json:"results"`
		}
		if err := getJSON(next, &body); err != nil {
			return out, err
		}
		for _, a := range body.Results {
			if a.IPv4 != "" {
				out = append(out, a)
			}
		}
		next = body.Next
	}
	return out, nil
}

// DiscoverCountry builds in-country targets: the user's own ISP servers first, then
// other major ISPs (by how many Speedtest servers they host) and RIPE Atlas anchors.
func DiscoverCountry(cc, myASN, myISP string, max int) ([]Discovered, error) {
	name := CountryName(cc)
	if name == "" {
		return nil, fmt.Errorf("unknown country %q", cc)
	}
	servers, err := SpeedtestServers(name, 100)
	if err != nil {
		return nil, err
	}
	var mine, others []Discovered
	bySponsor := map[string]int{}
	seenSponsor := map[string]bool{}
	for _, s := range servers {
		if !strings.EqualFold(s.CC, cc) {
			continue
		}
		bySponsor[strings.ToLower(s.Sponsor)]++
	}
	sort.SliceStable(servers, func(i, j int) bool {
		return bySponsor[strings.ToLower(servers[i].Sponsor)] > bySponsor[strings.ToLower(servers[j].Sponsor)]
	})
	myWords := significantWords(myISP)
	for _, s := range servers {
		if !strings.EqualFold(s.CC, cc) {
			continue
		}
		host, port := splitHostPort(s.Host)
		if host == "" {
			continue
		}
		d := Discovered{ID: "auto-st-" + s.ID, Name: s.Sponsor + " (" + s.Name + ")", Group: "domestic", Method: "tcp",
			Host: host, Port: port, Org: s.Sponsor, City: s.Name, Source: "speedtest"}
		if isMine(s.Sponsor, myWords) {
			d.Group = "isp"
			d.Name = "Your ISP: " + d.Name
			if len(mine) < 3 {
				mine = append(mine, d)
			}
			continue
		}
		key := strings.ToLower(s.Sponsor)
		if seenSponsor[key] {
			continue // one server per ISP keeps the list broad
		}
		seenSponsor[key] = true
		others = append(others, d)
	}
	out := append(mine, others...)
	if anchors, err := AtlasAnchors(cc); err == nil {
		for i, a := range anchors {
			if i >= 4 {
				break
			}
			out = append(out, Discovered{ID: fmt.Sprintf("auto-atlas-%d", a.ID), Name: fmt.Sprintf("%s (%s, RIPE Atlas)", a.Company, a.City),
				Group: "domestic", Method: "icmp", Host: a.IPv4, ASN: strconv.Itoa(a.ASv4), Org: a.Company, City: a.City, Source: "atlas"})
		}
	}
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out, nil
}

func splitHostPort(hp string) (string, int) {
	h, p, err := net.SplitHostPort(hp)
	if err != nil {
		return hp, 8080
	}
	port, _ := strconv.Atoi(p)
	if port == 0 {
		port = 8080
	}
	return h, port
}

var stopWords = map[string]bool{"limited": true, "ltd": true, "ltd.": true, "communications": true, "communication": true, "internet": true,
	"network": true, "networks": true, "online": true, "broadband": true, "the": true, "and": true, "&": true, "services": true, "service": true,
	"telecom": true, "co": true, "company": true, "pvt": true, "private": true, "isp": true, "as": true}

func significantWords(s string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ' ' || r == '-' || r == ',' || r == '.' || r == '(' || r == ')' }) {
		if len(w) >= 3 && !stopWords[w] && !(len(w) == 2) {
			out = append(out, w)
		}
	}
	return out
}

func isMine(sponsor string, my []string) bool {
	if len(my) == 0 {
		return false
	}
	sp := strings.ToLower(sponsor)
	for _, w := range my {
		if strings.Contains(sp, w) {
			return true
		}
	}
	return false
}

// UpstreamTargets turns traceroute hops into ping targets for the user's upstream
// networks (IIGs in Bangladesh). hops are (ip, asn) pairs from recent traceroutes.
func UpstreamTargets(upstreams []Neighbour, hops [][2]string, gw Glossary) []Discovered {
	want := map[string]Neighbour{}
	for i, u := range upstreams {
		if i >= 6 {
			break
		}
		want[u.ASN] = u
	}
	seen := map[string]bool{}
	var out []Discovered
	for _, h := range hops {
		ip, asn := h[0], h[1]
		u, ok := want[asn]
		if !ok || seen[asn] {
			continue
		}
		seen[asn] = true
		name := u.Name
		if name == "" {
			name = "AS" + asn
		}
		out = append(out, Discovered{ID: "auto-up-" + asn, Name: gw.GatewayShort + ": " + ShortOrgName(name), Group: "upstream",
			Method: "icmp", Host: ip, ASN: asn, Org: name, Source: "trace"})
	}
	return out
}

// cache for country discovery so restarts don't hammer public APIs
type discoveryCache struct {
	At      time.Time    `json:"at"`
	CC      string       `json:"cc"`
	ASN     string       `json:"asn"`
	Targets []Discovered `json:"targets"`
}
