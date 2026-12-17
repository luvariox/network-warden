package main

// Optional router access. Everything else works without it. Supported:
//   - OpenWrt via rpcd/ubus JSON-RPC (DHCP leases, host names, Wi-Fi clients with
//     signal, per-device traffic from nlbwmon when the user allows it)
//   - TP-Link Omada controllers via the official Open API (client list, traffic)
// Per-device DNS comes from the router's own dnsmasq log, forwarded by syslog to
// this PC. Credentials are typed by the user and stored DPAPI-encrypted.

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/luvariox/network-warden/internal/store"
)

type routerClient struct {
	MAC, IP, Name string
	WiFi          bool
	Signal        int
	Band          string
	Rx, Tx        int64 // cumulative counters (bytes)
	HasTraffic    bool
}

type routerResult struct {
	Model   string
	Clients []routerClient
	Traffic bool
	Note    string
}

func (e *Engine) routerPoll() { e.routerPoll2(false) }

// routerPoll2 reads the router and merges its client list. With test=true it also
// returns errors in a form suitable for the "Test connection" button.
func (e *Engine) routerPoll2(test bool) *RouterStatus {
	key := e.netKey()
	p := e.Config().netPrefs(key)
	st := &RouterStatus{Type: p.Router.Type, At: time.Now().UnixMilli()}
	if !p.RouterAccess || p.Router.Address == "" {
		st.Error = "Router access is off or no address is set"
		return st
	}
	rp := p.Router
	rp.Password = unprotect(rp.Password)
	var res *routerResult
	var err error
	switch rp.Type {
	case "openwrt", "":
		res, err = openwrtRead(rp)
	case "omada":
		res, err = omadaRead(rp)
	case "tplink-archer", "deco":
		err = errors.New("TP-Link Archer and Deco support is not in this beta yet. Network watch still lists devices without router access")
	default:
		err = errors.New("unknown router type")
	}
	if err != nil {
		st.Error = err.Error()
	} else {
		st.OK, st.Model, st.Clients, st.Traffic, st.Note = true, res.Model, len(res.Clients), res.Traffic, res.Note
	}
	e.lanLoad(key)
	e.lan.mu.Lock()
	prevOK := e.lan.router != nil && e.lan.router.OK
	if e.lan.syslog != nil {
		st.DNS = e.lan.syslog.receiving()
	}
	e.lan.router = st
	e.lan.mu.Unlock()
	if err != nil {
		if prevOK && !test {
			e.addEvent(store.Event{Level: "warn", Kind: "change", Layer: "lan", Title: "Can't read the router any more", Detail: err.Error()})
		}
		return st
	}
	e.mergeRouterClients(key, res)
	return st
}

// mergeRouterClients adds names, Wi-Fi details and traffic from the router.
func (e *Engine) mergeRouterClients(key string, res *routerResult) {
	now := time.Now()
	seen := map[string]string{}
	for _, c := range res.Clients {
		if m := normMAC(c.MAC); m != "" && c.IP != "" {
			seen[m] = c.IP
		}
	}
	// treat router-reported clients like a scan result for presence (no leave logic)
	if len(seen) > 0 {
		e.lanMergeFromRouter(seen)
	}
	l := &e.lan
	l.mu.Lock()
	var saves []Device
	type usage struct {
		mac    string
		rx, tx int64
	}
	var deltas []usage
	for _, c := range res.Clients {
		mac := normMAC(c.MAC)
		d := l.devices[mac]
		if d == nil {
			continue
		}
		if c.Name != "" && c.Name != "*" {
			if d.Name == "" || d.Name != c.Name {
				d.Name = c.Name
				d.named = true
				d.Hostnames = addUnique(d.Hostnames, c.Name)
			}
			if d.Kind == "" {
				d.Kind = guessKind(c.Name, d.Vendor)
			}
		}
		d.WiFi, d.Signal, d.Band = c.WiFi, c.Signal, c.Band
		if d.Source == "arp" {
			d.Source = "both"
		} else if d.Source == "" {
			d.Source = "router"
		}
		if c.HasTraffic {
			prev, ok := l.counters[mac]
			l.counters[mac] = [2]int64{c.Rx, c.Tx}
			if ok && c.Rx >= prev[0] && c.Tx >= prev[1] {
				deltas = append(deltas, usage{mac, c.Rx - prev[0], c.Tx - prev[1]})
			}
		}
		saves = append(saves, *d)
	}
	l.mu.Unlock()
	for _, u := range deltas {
		if u.rx > 0 || u.tx > 0 {
			e.store.AddDeviceUsage(key, u.mac, now, u.rx, u.tx)
		}
	}
	// today's totals for the dashboard
	if today, err := e.store.DeviceUsage(key, time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)); err == nil {
		l.mu.Lock()
		for mac, v := range today {
			if d := l.devices[mac]; d != nil {
				d.RxBytes, d.TxBytes = v[0], v[1]
			}
		}
		l.mu.Unlock()
	}
	for _, d := range saves {
		e.store.SaveDevice(key, d.MAC, d, time.UnixMilli(d.LastSeen))
	}
}

// lanMergeFromRouter records presence from the router without the leave logic of a full scan.
func (e *Engine) lanMergeFromRouter(seen map[string]string) {
	found := map[string]string{}
	for mac, ip := range seen {
		found[ip] = mac
	}
	// lanMerge with a non-nil map runs leave detection; give it only router clients by
	// merging them as ARP-cache-style entries instead.
	e.lan.mu.Lock()
	scanning := e.lan.scanning
	e.lan.mu.Unlock()
	if scanning {
		return
	}
	e.lanMergePartial(found)
}

// lanMergePartial is lanMerge without leave detection.
func (e *Engine) lanMergePartial(found map[string]string) {
	key := e.netKey()
	e.lanLoad(key)
	now := time.Now()
	l := &e.lan
	l.mu.Lock()
	var joined []*Device
	var saves []Device
	for ip, mac := range found {
		d := l.devices[mac]
		if d == nil {
			d = &Device{MAC: mac, IP: ip, FirstSeen: now.UnixMilli(), Vendor: ouiLookup(mac), Random: isRandomMAC(mac), Known: !l.baselined, Source: "router"}
			l.devices[mac] = d
			if l.baselined {
				joined = append(joined, d)
			}
		}
		d.IP, d.Online, d.LastSeen, d.offlineSince = ip, true, now.UnixMilli(), time.Time{}
		saves = append(saves, *d)
	}
	l.mu.Unlock()
	for _, d := range saves {
		e.store.SaveDevice(key, d.MAC, d, now)
	}
	for _, d := range joined {
		e.reportJoin(key, d)
	}
}

// ---------- HTTP helpers ----------

func routerHTTP(insecure bool) *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}, Proxy: nil} // #nosec: user opted in for self-signed router certificates
	return &http.Client{Timeout: 10 * time.Second, Transport: tr}
}

func routerBase(addr string) string {
	a := strings.TrimRight(strings.TrimSpace(addr), "/")
	if !strings.Contains(a, "://") {
		a = "https://" + a
	}
	return a
}

func postJSON(c *http.Client, url string, hdr map[string]string, in, out any) error {
	b, _ := json.Marshal(in)
	req, err := http.NewRequest("POST", url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return friendlyRouterErr(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode == 404 {
		return errors.New("the router doesn't offer this interface (HTTP 404). For OpenWrt, install the packages rpcd and uhttpd-mod-ubus")
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("router answered HTTP %d", resp.StatusCode)
	}
	return json.Unmarshal(body, out)
}

func getJSON(c *http.Client, url string, hdr map[string]string, out any) error {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return friendlyRouterErr(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
}

func friendlyRouterErr(err error) error {
	s := err.Error()
	switch {
	case strings.Contains(s, "certificate"):
		return errors.New("the router uses a self-signed certificate; tick \"Router uses a self-signed certificate\"")
	case strings.Contains(s, "refused"):
		return errors.New("the router refused the connection; check the address (http:// or https://)")
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline"):
		return errors.New("the router didn't answer; check the address")
	}
	return err
}

// ---------- OpenWrt ----------

type ubus struct {
	c       *http.Client
	url     string
	session string
	id      int
}

func (u *ubus) call(obj, method string, args any, out any) error {
	u.id++
	var resp struct {
		Result []json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if args == nil {
		args = map[string]any{}
	}
	in := map[string]any{"jsonrpc": "2.0", "id": u.id, "method": "call", "params": []any{u.session, obj, method, args}}
	if err := postJSON(u.c, u.url, nil, in, &resp); err != nil {
		return err
	}
	if resp.Error != nil {
		if resp.Error.Code == -32002 {
			return errors.New("access denied: the router user may not read " + obj + "." + method)
		}
		return errors.New(resp.Error.Message)
	}
	if len(resp.Result) == 0 {
		return errors.New("empty answer")
	}
	var code int
	json.Unmarshal(resp.Result[0], &code)
	if code != 0 {
		if code == 6 {
			return errors.New("permission denied for " + obj + "." + method)
		}
		return fmt.Errorf("%s.%s failed (ubus code %d)", obj, method, code)
	}
	if out != nil && len(resp.Result) > 1 {
		return json.Unmarshal(resp.Result[1], out)
	}
	return nil
}

func openwrtRead(rp RouterPref) (*routerResult, error) {
	u := &ubus{c: routerHTTP(rp.Insecure), url: routerBase(rp.Address) + "/ubus", session: "00000000000000000000000000000000"}
	var login struct {
		Session string `json:"ubus_rpc_session"`
	}
	if err := u.call("session", "login", map[string]string{"username": rp.Username, "password": rp.Password}, &login); err != nil {
		if strings.Contains(err.Error(), "permission denied") || strings.Contains(err.Error(), "access denied") {
			return nil, errors.New("wrong username or password")
		}
		return nil, err
	}
	u.session = login.Session
	res := &routerResult{}
	var board struct {
		Model string `json:"model"`
	}
	if u.call("system", "board", nil, &board) == nil {
		res.Model = board.Model
	}
	byMAC := map[string]*routerClient{}
	get := func(mac string) *routerClient {
		m := normMAC(mac)
		if m == "" {
			return nil
		}
		if c := byMAC[m]; c != nil {
			return c
		}
		c := &routerClient{MAC: m}
		byMAC[m] = c
		return c
	}
	var leases struct {
		Leases []struct {
			Hostname string `json:"hostname"`
			IP       string `json:"ipaddr"`
			MAC      string `json:"macaddr"`
		} `json:"dhcp_leases"`
	}
	if err := u.call("luci-rpc", "getDHCPLeases", nil, &leases); err == nil {
		for _, l := range leases.Leases {
			if c := get(l.MAC); c != nil {
				c.IP, c.Name = l.IP, l.Hostname
			}
		}
	} else {
		res.Note = "DHCP leases: " + err.Error() + ". "
	}
	var hints map[string]struct {
		Name    string   `json:"name"`
		IPAddrs []string `json:"ipaddrs"`
	}
	if u.call("luci-rpc", "getHostHints", nil, &hints) == nil {
		for mac, h := range hints {
			if c := get(mac); c != nil {
				if c.Name == "" {
					c.Name = h.Name
				}
				if c.IP == "" && len(h.IPAddrs) > 0 {
					c.IP = h.IPAddrs[0]
				}
			}
		}
	}
	var devs struct {
		Devices []string `json:"devices"`
	}
	if u.call("iwinfo", "devices", nil, &devs) == nil {
		for _, dev := range devs.Devices {
			var info struct {
				Frequency int `json:"frequency"`
			}
			u.call("iwinfo", "info", map[string]string{"device": dev}, &info)
			band := ""
			switch {
			case info.Frequency >= 5925:
				band = "6 GHz"
			case info.Frequency >= 4900:
				band = "5 GHz"
			case info.Frequency > 0:
				band = "2.4 GHz"
			}
			var al struct {
				Results []struct {
					MAC    string `json:"mac"`
					Signal int    `json:"signal"`
				} `json:"results"`
			}
			if u.call("iwinfo", "assoclist", map[string]string{"device": dev}, &al) == nil {
				for _, a := range al.Results {
					if c := get(a.MAC); c != nil {
						c.WiFi, c.Signal, c.Band = true, a.Signal, band
					}
				}
			}
		}
	}
	// nlbwmon per-device traffic (needs "file exec" permission for /usr/sbin/nlbw)
	var ex struct {
		Code   int    `json:"code"`
		Stdout string `json:"stdout"`
	}
	if err := u.call("file", "exec", map[string]any{"command": "/usr/sbin/nlbw", "params": []string{"-c", "json", "-g", "mac"}}, &ex); err == nil && ex.Code == 0 {
		if n := parseNlbw(ex.Stdout, get); n > 0 {
			res.Traffic = true
		}
	} else {
		res.Note += "Per-device traffic needs the nlbwmon package and permission to run /usr/sbin/nlbw."
	}
	for _, c := range byMAC {
		res.Clients = append(res.Clients, *c)
	}
	return res, nil
}

// parseNlbw reads `nlbw -c json -g mac` output.
func parseNlbw(s string, get func(string) *routerClient) int {
	var t struct {
		Columns []string `json:"columns"`
		Data    [][]any  `json:"data"`
	}
	if json.Unmarshal([]byte(s), &t) != nil {
		return 0
	}
	idx := map[string]int{}
	for i, c := range t.Columns {
		idx[c] = i
	}
	mi, ok1 := idx["mac"]
	ri, ok2 := idx["rx_bytes"]
	ti, ok3 := idx["tx_bytes"]
	if !ok1 || !ok2 || !ok3 {
		return 0
	}
	n := 0
	for _, row := range t.Data {
		if len(row) <= max(mi, ri, ti) {
			continue
		}
		mac, _ := row[mi].(string)
		rx, _ := row[ri].(float64)
		tx, _ := row[ti].(float64)
		if c := get(mac); c != nil {
			// nlbw counts from the router's point of view: its rx is the device's upload
			c.Rx, c.Tx, c.HasTraffic = int64(tx), int64(rx), true
			n++
		}
	}
	return n
}

// ---------- TP-Link Omada (Open API) ----------

func omadaRead(rp RouterPref) (*routerResult, error) {
	c := routerHTTP(rp.Insecure)
	base := routerBase(rp.Address)
	var info struct {
		Result struct {
			OmadacID      string `json:"omadacId"`
			ControllerVer string `json:"controllerVer"`
		} `json:"result"`
	}
	if err := getJSON(c, base+"/api/info", nil, &info); err != nil || info.Result.OmadacID == "" {
		return nil, fmt.Errorf("not an Omada controller at this address (%v)", err)
	}
	id := info.Result.OmadacID
	clientID := rp.ClientID
	if clientID == "" {
		clientID = rp.Username
	}
	var tok struct {
		ErrorCode int    `json:"errorCode"`
		Msg       string `json:"msg"`
		Result    struct {
			AccessToken string `json:"accessToken"`
		} `json:"result"`
	}
	if err := postJSON(c, base+"/openapi/authorize/token?grant_type=client_credentials", nil,
		map[string]string{"omadacId": id, "client_id": clientID, "client_secret": rp.Password}, &tok); err != nil {
		return nil, err
	}
	if tok.ErrorCode != 0 || tok.Result.AccessToken == "" {
		return nil, fmt.Errorf("Omada refused the client ID/secret: %s", tok.Msg)
	}
	hdr := map[string]string{"Authorization": "AccessToken=" + tok.Result.AccessToken}
	site := rp.SiteID
	if site == "" {
		var sites struct {
			Result struct {
				Data []struct {
					SiteID string `json:"siteId"`
				} `json:"data"`
			} `json:"result"`
		}
		if err := getJSON(c, base+"/openapi/v1/"+id+"/sites?page=1&pageSize=10", hdr, &sites); err != nil || len(sites.Result.Data) == 0 {
			return nil, fmt.Errorf("couldn't list Omada sites (%v)", err)
		}
		site = sites.Result.Data[0].SiteID
	}
	var cl struct {
		ErrorCode int `json:"errorCode"`
		Result    struct {
			Data []struct {
				MAC         string `json:"mac"`
				Name        string `json:"name"`
				HostName    string `json:"hostName"`
				IP          string `json:"ip"`
				Wireless    bool   `json:"wireless"`
				RSSI        int    `json:"rssi"`
				TrafficDown int64  `json:"trafficDown"`
				TrafficUp   int64  `json:"trafficUp"`
				RadioID     int    `json:"radioId"`
			} `json:"data"`
		} `json:"result"`
	}
	if err := getJSON(c, base+"/openapi/v1/"+id+"/sites/"+site+"/clients?page=1&pageSize=500", hdr, &cl); err != nil {
		return nil, err
	}
	res := &routerResult{Model: "Omada controller " + info.Result.ControllerVer, Traffic: true}
	for _, x := range cl.Result.Data {
		name := x.Name
		if name == "" || normMAC(name) != "" {
			name = x.HostName
		}
		band := ""
		if x.Wireless {
			band = map[int]string{0: "2.4 GHz", 1: "5 GHz", 2: "5 GHz", 3: "6 GHz"}[x.RadioID]
		}
		res.Clients = append(res.Clients, routerClient{MAC: x.MAC, IP: x.IP, Name: name, WiFi: x.Wireless, Signal: x.RSSI, Band: band,
			Rx: x.TrafficDown, Tx: x.TrafficUp, HasTraffic: true})
	}
	return res, nil
}

// ---------- DNS log via syslog ----------

// dnsSyslog receives the router's syslog (UDP) and keeps dnsmasq query lines.
type dnsSyslog struct {
	conn    *net.UDPConn
	router  string
	mu      sync.Mutex
	last    time.Time
	pending []store.DNSEntry
}

const syslogPort = 5514

var dnsmasqQuery = regexp.MustCompile(`query\[(\w+)\] (\S+) from (\S+)`)

func (e *Engine) syncSyslog(on bool) {
	l := &e.lan
	l.mu.Lock()
	cur := l.syslog
	l.mu.Unlock()
	e.mu.RLock()
	gw := e.adapter.Gateway
	var bind string
	if len(e.adapter.IPv4) > 0 {
		bind = e.adapter.IPv4[0]
	}
	e.mu.RUnlock()
	if !on || bind == "" {
		if cur != nil {
			cur.conn.Close()
			l.mu.Lock()
			l.syslog = nil
			l.mu.Unlock()
		}
		return
	}
	if cur != nil && cur.router == gw {
		return
	}
	if cur != nil {
		cur.conn.Close()
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(bind), Port: syslogPort})
	if err != nil {
		log.Printf("syslog listen: %v", err)
		return
	}
	s := &dnsSyslog{conn: conn, router: gw}
	l.mu.Lock()
	l.syslog = s
	l.mu.Unlock()
	go s.run(e)
}

func (s *dnsSyslog) receiving() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Since(s.last) < 10*time.Minute
}

func (s *dnsSyslog) run(e *Engine) {
	buf := make([]byte, 4096)
	flush := time.NewTicker(10 * time.Second)
	defer flush.Stop()
	go func() {
		for range flush.C {
			s.mu.Lock()
			batch := s.pending
			s.pending = nil
			s.mu.Unlock()
			if len(batch) > 0 {
				e.lan.mu.Lock()
				byIP := map[string]string{}
				for _, d := range e.lan.devices {
					byIP[d.IP] = d.MAC
				}
				e.lan.mu.Unlock()
				for i := range batch {
					batch[i].MAC = byIP[batch[i].Client]
				}
				if err := e.store.AddDNS(e.netKey(), batch); err != nil {
					log.Printf("dns log: %v", err)
				}
			}
		}
	}()
	for {
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if from.IP.String() != s.router { // only accept the router's own log
			continue
		}
		m := dnsmasqQuery.FindStringSubmatch(string(buf[:n]))
		if m == nil {
			continue
		}
		s.mu.Lock()
		s.last = time.Now()
		if len(s.pending) < 20000 {
			s.pending = append(s.pending, store.DNSEntry{T: time.Now().UnixMilli(), Client: m[3], Name: strings.ToLower(m[2]), QType: m[1]})
		}
		s.mu.Unlock()
	}
}
