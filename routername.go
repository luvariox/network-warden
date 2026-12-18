package main

import (
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// routerModel asks the router for its own name (brand and model) with UPnP,
// the way Windows' Network view finds it. It only talks to the router on the
// local network: the search goes to the local multicast address, and the
// description is only read from the router's own IP address.
func routerModel(gateway string) string {
	gw := net.ParseIP(gateway)
	if gw == nil || gw.To4() == nil {
		return ""
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return ""
	}
	defer conn.Close()
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	for _, st := range []string{"urn:schemas-upnp-org:device:InternetGatewayDevice:1", "upnp:rootdevice"} {
		msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: " + st + "\r\n\r\n"
		conn.WriteToUDP([]byte(msg), dst)
		conn.WriteToUDP([]byte(msg), dst) // UDP may drop the first packet
	}
	conn.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
	seen := map[string]bool{}
	buf := make([]byte, 4096)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			return ""
		}
		if !from.IP.Equal(gw) {
			continue // only the router itself
		}
		loc := ssdpHeader(string(buf[:n]), "location")
		if loc == "" || seen[loc] {
			continue
		}
		seen[loc] = true
		if name := readDeviceName(loc, gw); name != "" {
			return name
		}
	}
}

func ssdpHeader(resp, name string) string {
	for _, line := range strings.Split(resp, "\r\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

type upnpDevice struct {
	FriendlyName string       `xml:"friendlyName"`
	Manufacturer string       `xml:"manufacturer"`
	ModelName    string       `xml:"modelName"`
	ModelNumber  string       `xml:"modelNumber"`
	Children     []upnpDevice `xml:"deviceList>device"`
}

// readDeviceName fetches the UPnP description, only from the router's address.
func readDeviceName(loc string, gw net.IP) string {
	u, err := url.Parse(loc)
	if err != nil || u.Scheme != "http" || !net.ParseIP(u.Hostname()).Equal(gw) {
		return ""
	}
	c := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(u.String())
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	var d struct {
		Device upnpDevice `xml:"device"`
	}
	if xml.Unmarshal(b, &d) != nil {
		return ""
	}
	return deviceDisplayName(d.Device)
}

// deviceDisplayName makes "TP-Link Archer C6" from a UPnP description.
func deviceDisplayName(d upnpDevice) string {
	clean := func(s string) string {
		s = strings.Join(strings.Fields(s), " ")
		if len([]rune(s)) > 40 {
			s = string([]rune(s)[:40])
		}
		return s
	}
	brand := clean(d.Manufacturer)
	if i := strings.IndexAny(brand, ",("); i > 0 {
		brand = strings.TrimSpace(brand[:i])
	}
	for _, suffix := range []string{" Technologies Co.", " Technologies", " Co. Ltd.", " Co., Ltd.", " Corporation", " Inc.", " Ltd.", " Limited"} {
		brand = strings.TrimSuffix(brand, suffix)
	}
	model := clean(d.ModelName)
	if num := clean(d.ModelNumber); num != "" && !strings.Contains(strings.ToLower(model), strings.ToLower(num)) && len(num) < 16 {
		model = strings.TrimSpace(model + " " + num)
	}
	generic := func(s string) bool {
		l := strings.ToLower(s)
		return l == "" || strings.Contains(l, "internetgatewaydevice") || l == "router" || l == "gateway" || l == "wireless router" || strings.HasPrefix(l, "uuid")
	}
	switch {
	case !generic(model) && brand != "" && !strings.Contains(strings.ToLower(model), strings.ToLower(brand)):
		return brand + " " + model
	case !generic(model):
		return model
	case !generic(clean(d.FriendlyName)):
		return clean(d.FriendlyName)
	case brand != "":
		return brand + " router"
	}
	return ""
}

// router names are looked up once per router (hardware ID) and kept
var routerNames struct {
	sync.Mutex
	m map[string]string
}

func cachedRouterModel(mac string) (string, bool) {
	routerNames.Lock()
	defer routerNames.Unlock()
	v, ok := routerNames.m[strings.ToLower(mac)]
	return v, ok
}

func rememberRouterModel(mac, name string) {
	routerNames.Lock()
	defer routerNames.Unlock()
	if routerNames.m == nil {
		routerNames.m = map[string]string{}
	}
	routerNames.m[strings.ToLower(mac)] = name
}
