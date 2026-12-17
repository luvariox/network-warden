package main

// Network watch: which devices are on the local network. Off by default on every
// network; the user turns it on per network. Uses only this PC's own view of the
// network (ARP requests, the ARP cache, reverse DNS, NetBIOS names) and, if the user
// allows it, the router's client list. Never intercepts anyone's traffic.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/luvariox/network-warden/internal/store"
	"github.com/luvariox/network-warden/internal/win"
)

// Device is one device seen on a network.
type Device struct {
	MAC        string   `json:"mac"` // AA:BB:CC:DD:EE:FF
	IP         string   `json:"ip"`
	Name       string   `json:"name"`
	CustomName string   `json:"customName,omitempty"`
	Vendor     string   `json:"vendor"`
	Kind       string   `json:"kind"` // router | this-pc | phone | computer | tv | printer | iot | unknown
	FirstSeen  int64    `json:"firstSeen"`
	LastSeen   int64    `json:"lastSeen"`
	Online     bool     `json:"online"`
	Known      bool     `json:"known"`
	Random     bool     `json:"randomMac,omitempty"` // private (randomised) Wi-Fi address
	IPs        []string `json:"ips,omitempty"`
	Hostnames  []string `json:"hostnames,omitempty"`
	RxBytes    int64    `json:"rxBytes,omitempty"` // today, from the router
	TxBytes    int64    `json:"txBytes,omitempty"`
	Source     string   `json:"source,omitempty"` // arp | router | both
	WiFi       bool     `json:"wifi,omitempty"`
	Signal     int      `json:"signal,omitempty"` // dBm, from the router
	Band       string   `json:"band,omitempty"`

	offlineSince time.Time
	named        bool
}

// RouterStatus reports the router connection.
type RouterStatus struct {
	Type    string `json:"type"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Model   string `json:"model,omitempty"`
	At      int64  `json:"at,omitempty"`
	Clients int    `json:"clients,omitempty"`
	Traffic bool   `json:"traffic"` // per-device traffic available
	DNS     bool   `json:"dns"`     // DNS log arriving
	Note    string `json:"note,omitempty"`
}

// LanView is what the dashboard shows.
type LanView struct {
	Enabled  bool          `json:"enabled"`
	Scanning bool          `json:"scanning"`
	LastScan int64         `json:"lastScan"`
	Devices  []Device      `json:"devices"`
	Router   *RouterStatus `json:"router,omitempty"`
	Subnet   string        `json:"subnet,omitempty"`
}

type lanState struct {
	mu        sync.Mutex
	net       string
	devices   map[string]*Device
	baselined bool // first scan of a network records devices without alerting
	scanning  bool
	lastScan  time.Time
	subnet    string
	router    *RouterStatus
	counters  map[string][2]int64 // router traffic counters, for deltas
	syslog    *dnsSyslog
}

const (
	leaveGrace  = 10 * time.Minute // offline this long = "left"
	returnAfter = 30 * time.Minute // back after this long = "returned" event
)

// lanTick schedules network-watch work; called from housekeeping.
func (e *Engine) lanTick(cfg *Config) {
	key := e.netKey()
	p := cfg.netPrefs(key)
	on := p.Watch && key != ""
	e.every("lanscan", on, 5*time.Minute, 15*time.Second, e.lanScan)
	e.every("lanarp", on, time.Minute, 45*time.Second, func() { e.lanMerge(nil) })
	e.every("router", on && p.RouterAccess && p.Router.Address != "", 2*time.Minute, 20*time.Second, e.routerPoll)
	e.every("oui", on, 24*time.Hour, 5*time.Second, e.refreshOUI)
	e.syncSyslog(on && p.RouterAccess && p.Router.Syslog)
}

// lanNetworkChanged forgets the in-memory device list when the network changes.
func (e *Engine) lanNetworkChanged() {
	l := &e.lan
	l.mu.Lock()
	l.net, l.devices, l.router, l.counters, l.baselined = "", nil, nil, nil, false
	l.mu.Unlock()
	e.runNow("lanscan")
	e.runNow("router")
}

// lanLoad makes sure the device list for the current network is loaded.
func (e *Engine) lanLoad(key string) {
	l := &e.lan
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.net == key && l.devices != nil {
		return
	}
	l.net, l.devices, l.counters = key, map[string]*Device{}, map[string][2]int64{}
	saved, err := e.store.Devices(key)
	if err != nil {
		log.Printf("devices: %v", err)
	}
	for mac, raw := range saved {
		var d Device
		if json.Unmarshal(raw, &d) == nil {
			d.Online = false
			d.named = d.Name != ""
			d.MAC = mac
			if v := ouiLookup(mac); v != "" { // maker names improve as the list is refreshed
				d.Vendor = v
			}
			l.devices[mac] = &d
		}
	}
	l.baselined = len(l.devices) > 0
}

// lanScan sends an ARP request to every address in this PC's /24 and merges results.
func (e *Engine) lanScan() {
	key := e.netKey()
	if key == "" {
		return
	}
	e.lanLoad(key)
	e.mu.RLock()
	ips, gw := append([]string(nil), e.adapter.IPv4...), e.adapter.Gateway
	e.mu.RUnlock()
	var own net.IP
	for _, s := range ips {
		if ip := net.ParseIP(s).To4(); ip != nil && ip.IsPrivate() {
			own = ip
			break
		}
	}
	if own == nil {
		return
	}
	l := &e.lan
	l.mu.Lock()
	if l.scanning {
		l.mu.Unlock()
		return
	}
	l.scanning = true
	l.subnet = fmt.Sprintf("%d.%d.%d.0/24", own[0], own[1], own[2])
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.scanning, l.lastScan = false, time.Now()
		l.mu.Unlock()
	}()

	found := map[string]string{} // ip -> mac
	var mu sync.Mutex
	jobs := make(chan net.IP)
	var wg sync.WaitGroup
	for w := 0; w < 32; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if mac, err := win.ResolveMAC(ip); err == nil && mac != "" {
					mu.Lock()
					found[ip.String()] = mac
					mu.Unlock()
				}
			}
		}()
	}
	base := binary.BigEndian.Uint32(own) &^ 0xff
	for i := uint32(1); i < 255; i++ {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, base|i)
		if !ip.Equal(own) {
			jobs <- ip
		}
	}
	close(jobs)
	wg.Wait()
	_ = gw
	e.lanMerge(found)
}

// lanMerge combines a scan result (or just the ARP cache when found is nil) into the
// device list, raises join/leave/IP-change events and saves changes.
func (e *Engine) lanMerge(found map[string]string) {
	key := e.netKey()
	if key == "" {
		return
	}
	e.lanLoad(key)
	e.mu.RLock()
	ifIndex, gw, myMAC := e.adapter.IfIndex, e.adapter.Gateway, e.adapter.MAC
	myIPs := append([]string(nil), e.adapter.IPv4...)
	e.mu.RUnlock()
	seen := map[string]string{} // mac -> ip
	for ip, mac := range found {
		seen[normMAC(mac)] = ip
	}
	if nb, err := win.Neighbours(); err == nil {
		for _, n := range nb {
			if n.IfIndex == ifIndex && n.Dynamic && isLANUnicast(n.IP) {
				if _, ok := seen[normMAC(n.MAC)]; !ok {
					seen[normMAC(n.MAC)] = n.IP
				}
			}
		}
	}
	if m := normMAC(myMAC); m != "" && len(myIPs) > 0 {
		seen[m] = myIPs[0]
	}
	now := time.Now()
	l := &e.lan
	l.mu.Lock()
	var joined, changed []*Device
	var events []store.Event
	for mac, ip := range seen {
		d := l.devices[mac]
		if d == nil {
			d = &Device{MAC: mac, IP: ip, FirstSeen: now.UnixMilli(), Vendor: ouiLookup(mac), Random: isRandomMAC(mac), Known: !l.baselined, Source: "arp"}
			l.devices[mac] = d
			if l.baselined {
				joined = append(joined, d)
			}
		} else if d.IP != ip && ip != "" {
			if d.IP != "" && d.Online {
				events = append(events, store.Event{Level: "info", Kind: "device", Layer: "device", Title: deviceLabel(d) + " changed address " + d.IP + " → " + ip})
			}
			d.IPs = addUnique(d.IPs, d.IP)
			d.IP = ip
		}
		if !d.Online && !d.offlineSince.IsZero() && now.Sub(d.offlineSince) > returnAfter && d.Known {
			events = append(events, store.Event{Level: "info", Kind: "device", Layer: "device", Title: deviceLabel(d) + " is back on the network", Detail: "Away for " + humanDur(now.Sub(d.offlineSince))})
		}
		switch {
		case mac == normMAC(myMAC):
			d.Kind = "this-pc"
			if d.Name == "" {
				d.Name = win.ComputerName() + " (this PC)"
				d.named = true
			}
		case ip == gw:
			d.Kind = "router"
		}
		d.Online, d.LastSeen, d.offlineSince = true, now.UnixMilli(), time.Time{}
		changed = append(changed, d)
	}
	// devices not seen: mark offline after the grace period (only after a full scan)
	if found != nil {
		for _, d := range l.devices {
			if _, ok := seen[d.MAC]; ok || !d.Online {
				continue
			}
			if now.Sub(time.UnixMilli(d.LastSeen)) > leaveGrace {
				d.Online, d.offlineSince = false, time.UnixMilli(d.LastSeen)
				changed = append(changed, d)
				if d.Known && d.Kind != "router" {
					events = append(events, store.Event{Level: "info", Kind: "device", Layer: "device", Title: deviceLabel(d) + " left the network"})
				}
			}
		}
		l.baselined = true
	}
	var toName []*Device
	for _, d := range changed {
		if !d.named {
			d.named = true
			toName = append(toName, d)
		}
	}
	saves := make([]Device, 0, len(changed))
	for _, d := range changed {
		saves = append(saves, *d)
	}
	l.mu.Unlock()

	for _, d := range saves {
		e.store.SaveDevice(key, d.MAC, d, time.UnixMilli(d.LastSeen))
	}
	for _, ev := range events {
		e.addEvent(ev)
	}
	if len(toName) > 0 {
		go e.nameDevices(key, toName)
	}
	for _, d := range joined {
		e.reportJoin(key, d)
	}
}

func (e *Engine) reportJoin(key string, d *Device) {
	l := &e.lan
	l.mu.Lock()
	label, detail := deviceLabel(d), d.IP+" · "+d.MAC
	if d.Vendor != "" {
		detail += " · " + d.Vendor
	}
	if d.Random {
		detail += " · private (randomised) address, usually a phone or tablet"
	}
	l.mu.Unlock()
	e.addEvent(store.Event{Level: "warn", Kind: "device", Layer: "device", Key: "device:" + d.MAC, Title: "New device joined: " + label, Detail: detail})
	e.maybeNotify("join:"+d.MAC, "devices", "New device on "+e.netName(), label+" ("+detail+")", "warn")
}

// nameDevices looks up names by reverse DNS (most routers answer for DHCP clients)
// and NetBIOS (Windows PCs, NAS boxes).
func (e *Engine) nameDevices(key string, ds []*Device) {
	for _, d := range ds {
		e.lan.mu.Lock()
		ip, has := d.IP, d.Name != ""
		e.lan.mu.Unlock()
		if has || ip == "" {
			continue
		}
		name := reverseName(ip)
		if name == "" {
			name = netbiosName(ip)
		}
		if name == "" {
			continue
		}
		e.lan.mu.Lock()
		if e.lan.net != key {
			e.lan.mu.Unlock()
			return
		}
		d.Name = name
		d.Hostnames = addUnique(d.Hostnames, name)
		if d.Kind == "" {
			d.Kind = guessKind(name, d.Vendor)
		}
		cp := *d
		e.lan.mu.Unlock()
		e.store.SaveDevice(key, cp.MAC, cp, time.UnixMilli(cp.LastSeen))
	}
}

func reverseName(ip string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	n := strings.TrimSuffix(names[0], ".")
	for _, suf := range []string{".lan", ".local", ".home", ".localdomain", ".home.arpa"} {
		n = strings.TrimSuffix(n, suf)
	}
	return n
}

// netbiosName sends a NetBIOS node-status query (UDP 137) and returns the
// workstation name.
func netbiosName(ip string) string {
	c, err := net.DialTimeout("udp4", net.JoinHostPort(ip, "137"), time.Second)
	if err != nil {
		return ""
	}
	defer c.Close()
	q := []byte{0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 'C', 'K'}
	for i := 0; i < 30; i++ {
		q = append(q, 'A')
	}
	q = append(q, 0, 0, 0x21, 0, 1)
	c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, err := c.Write(q); err != nil {
		return ""
	}
	b := make([]byte, 1024)
	n, err := c.Read(b)
	if err != nil {
		return ""
	}
	return parseNBStat(b[:n])
}

func parseNBStat(b []byte) string {
	// header 12 + name 34 + type/class 4 + ttl 4 + rdlength 2 = 56, then count
	if len(b) < 57 {
		return ""
	}
	cnt := int(b[56])
	for i := 0; i < cnt; i++ {
		off := 57 + i*18
		if off+18 > len(b) {
			break
		}
		name := strings.TrimRight(string(b[off:off+15]), " \x00")
		suffix, flags := b[off+15], binary.BigEndian.Uint16(b[off+16:])
		if suffix == 0x00 && flags&0x8000 == 0 && name != "" { // unique workstation name
			return name
		}
	}
	return ""
}

func guessKind(name, vendor string) string {
	s := strings.ToLower(name + " " + vendor)
	switch {
	case containsAny(s, "iphone", "android", "galaxy", "pixel", "redmi", "poco", "oneplus", "oppo", "vivo", "realme", "huawei-p", "phone"):
		return "phone"
	case containsAny(s, "ipad", "tab"):
		return "tablet"
	case containsAny(s, "tv", "roku", "chromecast", "firetv", "bravia", "webos", "tizen"):
		return "tv"
	case containsAny(s, "printer", "epson", "canon", "brother", "hp ", "laserjet"):
		return "printer"
	case containsAny(s, "desktop", "laptop", "pc", "macbook", "imac", "thinkpad"):
		return "computer"
	case containsAny(s, "esp", "tuya", "espressif", "shelly", "sonoff", "camera", "cam", "nest", "echo", "alexa"):
		return "iot"
	}
	return ""
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func deviceLabel(d *Device) string {
	switch {
	case d.CustomName != "":
		return d.CustomName
	case d.Name != "":
		return d.Name
	case d.Vendor != "":
		return d.Vendor + " device"
	case d.Random:
		return "Phone or tablet (private address)"
	}
	return "Unknown device " + d.MAC
}

func addUnique(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	if len(list) >= 8 {
		list = list[1:]
	}
	return append(list, v)
}

// normMAC returns AA:BB:CC:DD:EE:FF for any common MAC spelling ("" if invalid).
func normMAC(s string) string {
	var h []byte
	for _, c := range []byte(strings.ToUpper(s)) {
		if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') {
			h = append(h, c)
		}
	}
	if len(h) != 12 {
		return ""
	}
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.Write(h[i : i+2])
	}
	return b.String()
}

// isRandomMAC reports a locally administered (randomised / private) address.
func isRandomMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	var b byte
	fmt.Sscanf(mac[:2], "%02X", &b)
	return b&0x02 != 0 && b&0x01 == 0
}

func isLANUnicast(s string) bool {
	ip := net.ParseIP(s).To4()
	return ip != nil && ip.IsPrivate() && ip[3] != 255 && ip[3] != 0 && !ip.IsMulticast()
}

// lanView is the dashboard snapshot (nil when network watch is off).
func (e *Engine) lanView() *LanView {
	key := e.netKey()
	if key == "" || !e.Config().netPrefs(key).Watch {
		return nil
	}
	l := &e.lan
	l.mu.Lock()
	defer l.mu.Unlock()
	v := &LanView{Enabled: true, Scanning: l.scanning, Subnet: l.subnet, Router: l.router}
	if !l.lastScan.IsZero() {
		v.LastScan = l.lastScan.UnixMilli()
	}
	if l.net != key {
		return v
	}
	for _, d := range l.devices {
		v.Devices = append(v.Devices, *d)
	}
	order := map[string]int{"router": 0, "this-pc": 1}
	sort.Slice(v.Devices, func(i, j int) bool {
		a, b := v.Devices[i], v.Devices[j]
		oa, oka := order[a.Kind]
		ob, okb := order[b.Kind]
		if oka != okb || (oka && okb && oa != ob) {
			return oka && (!okb || oa < ob)
		}
		if a.Online != b.Online {
			return a.Online
		}
		return ipLess(a.IP, b.IP)
	})
	return v
}

func ipLess(a, b string) bool {
	x, y := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if x == nil || y == nil {
		return a < b
	}
	return binary.BigEndian.Uint32(x) < binary.BigEndian.Uint32(y)
}

func (e *Engine) registerLanRoutes(api, post func(string, http.HandlerFunc)) {
	post("/api/lan/device", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			MAC        string
			CustomName *string
			Known      *bool
		}
		if !readJSON(w, r, &in) {
			return
		}
		key := e.netKey()
		e.lanLoad(key)
		l := &e.lan
		l.mu.Lock()
		d := l.devices[normMAC(in.MAC)]
		if d == nil {
			l.mu.Unlock()
			jsonErr(w, 404, "Unknown device")
			return
		}
		if in.CustomName != nil {
			d.CustomName = strings.TrimSpace(*in.CustomName)
			if len(d.CustomName) > 60 {
				d.CustomName = d.CustomName[:60]
			}
		}
		if in.Known != nil {
			d.Known = *in.Known
		}
		cp := *d
		l.mu.Unlock()
		e.store.SaveDevice(key, cp.MAC, cp, time.UnixMilli(cp.LastSeen))
		writeJSON(w, cp)
	})
	post("/api/lan/known-all", func(w http.ResponseWriter, r *http.Request) {
		key := e.netKey()
		e.lanLoad(key)
		l := &e.lan
		l.mu.Lock()
		var saves []Device
		for _, d := range l.devices {
			if !d.Known {
				d.Known = true
				saves = append(saves, *d)
			}
		}
		l.mu.Unlock()
		for _, d := range saves {
			e.store.SaveDevice(key, d.MAC, d, time.UnixMilli(d.LastSeen))
		}
		writeJSON(w, map[string]int{"marked": len(saves)})
	})
	post("/api/lan/forget", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ MAC string }
		if !readJSON(w, r, &in) {
			return
		}
		key, mac := e.netKey(), normMAC(in.MAC)
		e.lan.mu.Lock()
		delete(e.lan.devices, mac)
		e.lan.mu.Unlock()
		e.store.DeleteDevice(key, mac)
		writeJSON(w, map[string]bool{"ok": true})
	})
	post("/api/lan/scan", func(w http.ResponseWriter, r *http.Request) {
		if !e.Config().netPrefs(e.netKey()).Watch {
			jsonErr(w, 409, "Network watch is off for this network")
			return
		}
		go e.lanScan()
		writeJSON(w, map[string]bool{"ok": true})
	})
	api("/api/lan/dns", func(w http.ResponseWriter, r *http.Request) {
		from, to := rangeParams(r, 24*time.Hour)
		key := e.netKey()
		q := r.URL.Query()
		if q.Get("top") == "1" {
			top, err := e.store.TopDNS(key, from, intParam(r, "limit", 50))
			if err != nil {
				jsonErr(w, 500, err.Error())
				return
			}
			writeJSON(w, top)
			return
		}
		log, err := e.store.DNSLog(key, q.Get("client"), q.Get("q"), from, to, intParam(r, "limit", 500))
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		writeJSON(w, log)
	})
	post("/api/router/test", func(w http.ResponseWriter, r *http.Request) {
		st := e.routerPoll2(true)
		writeJSON(w, st)
	})
}
