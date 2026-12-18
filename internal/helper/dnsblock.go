package helper

// DNS blocking on this PC. The helper runs a small DNS server on 127.0.0.1
// that answers "nothing here" for names on the chosen block lists and passes
// every other lookup to the DNS servers the PC used before. Windows is pointed
// at it only while the helper runs: stopping, removing or crashing the helper
// puts the previous DNS settings back (a crash is followed by an automatic
// restart within seconds). Block lists are downloaded by the helper itself so
// blocking keeps working while the Network Warden window is closed.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luvariox/network-warden/internal/dnsfilter"
	"github.com/luvariox/network-warden/internal/etw"
	"golang.org/x/sys/windows/registry"
)

// DNSList is a block list to download.
type DNSList struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

// DNSConfig is what the app sends: lists plus the user's own allow and block names.
type DNSConfig struct {
	Lists []DNSList `json:"lists"`
	Allow []string  `json:"allow"`
	Block []string  `json:"block"`
}

// savedDNS is an adapter's DNS setting from before blocking was turned on.
type savedDNS struct {
	Index int      `json:"index"`
	Alias string   `json:"alias"`
	GUID  string   `json:"guid"`
	V4    []string `json:"v4,omitempty"` // static servers; empty = from the network (DHCP)
	V6    []string `json:"v6,omitempty"`
}

type dnsState struct {
	Enabled     bool       `json:"enabled"`
	Config      DNSConfig  `json:"config"`
	Saved       []savedDNS `json:"saved,omitempty"` // adapters currently pointed at the helper
	PausedUntil int64      `json:"pausedUntil,omitempty"`
}

// DNSListStatus describes one downloaded list.
type DNSListStatus struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Rules   int    `json:"rules"`
	Updated int64  `json:"updated,omitempty"`
	Error   string `json:"error,omitempty"`
}

// DNSStatus is the state of DNS blocking.
type DNSStatus struct {
	Enabled     bool            `json:"enabled"`
	Running     bool            `json:"running"` // the DNS server answers
	PausedUntil int64           `json:"pausedUntil,omitempty"`
	Rules       int             `json:"rules"`
	Lists       []DNSListStatus `json:"lists"`
	Adapters    []string        `json:"adapters"`           // adapters pointed at the helper
	Upstreams   []string        `json:"upstreams"`          // where allowed lookups go
	Fallback    bool            `json:"fallback,omitempty"` // no DNS server known: public ones are used
	Loading     bool            `json:"loading,omitempty"`  // block lists are being downloaded
	Watching    bool            `json:"watching"`           // which-app attribution works
	Error       string          `json:"error,omitempty"`    // last problem
	Queries     uint64          `json:"queries"`            // since the helper started
	Blocked     uint64          `json:"blocked"`            // since the helper started
	Conflict    string          `json:"conflict,omitempty"` // another DNS filter found
}

// DNSHit is how often a blocked name was asked for (by an app when known).
type DNSHit struct {
	Name string `json:"name"`
	App  string `json:"app,omitempty"`
	List string `json:"list,omitempty"`
	N    int    `json:"n"`
}

// DNSStats are the counts since the previous request.
type DNSStats struct {
	Queries uint64   `json:"queries"`
	Blocked uint64   `json:"blocked"`
	Hits    []DNSHit `json:"hits"`    // blocked names seen by the DNS server
	AppHits []DNSHit `json:"appHits"` // blocked names per app (from Windows' DNS events)
}

const (
	selfTestName = "networkwarden-selftest.invalid"
	maxHitKeys   = 5000
)

var fallbackDNS = []string{"1.1.1.1", "8.8.8.8"}

type dnsBlocker struct {
	mu        sync.Mutex
	srv       *dnsfilter.Server
	srv6      *dnsfilter.Server // on ::1, when IPv6 works
	watch     *etw.DNSWatch
	rules     atomic.Pointer[dnsfilter.Rules]
	paused    atomic.Int64 // unix ms
	lists     map[string]DNSListStatus
	upstreams atomic.Pointer[[]string]
	fallback  atomic.Bool
	lastErr   string
	conflict  string
	loading   atomic.Bool

	statMu       sync.Mutex
	queries      uint64
	blocked      uint64
	hits         map[[2]string]int // name, list
	appHits      map[[3]string]int // name, app path, list
	lastQ, lastB uint64
}

var dnsb dnsBlocker

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

func listsDir() string { return filepath.Join(DataDir(), "lists") }

// validDNSConfig checks what the app sent.
func validDNSConfig(c *DNSConfig) error {
	if c == nil {
		return errors.New("missing settings")
	}
	if len(c.Lists) > 30 || len(c.Allow) > 5000 || len(c.Block) > 5000 {
		return errors.New("too many entries")
	}
	for _, l := range c.Lists {
		if !idRe.MatchString(l.ID) || !strings.HasPrefix(l.URL, "https://") || len(l.URL) > 500 || len(l.Name) > 100 {
			return fmt.Errorf("invalid list %q", l.ID)
		}
	}
	clean := func(in []string) []string {
		out := []string{}
		for _, d := range in {
			if d = dnsfilter.Normalize(d); d != "" {
				out = append(out, d)
			}
		}
		return out
	}
	c.Allow, c.Block = clean(c.Allow), clean(c.Block)
	return nil
}

// ---------- block lists ----------

var listClient = &http.Client{Timeout: 90 * time.Second}

func downloadList(l DNSList) error {
	req, _ := http.NewRequest("GET", l.URL, nil)
	req.Header.Set("User-Agent", "NetworkWarden/2.0 (+https://github.com/luvariox/network-warden)")
	resp, err := listClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 40<<20))
	if err != nil {
		return err
	}
	if n := dnsfilter.NewRules().AddList("", bytes.NewReader(b)); n == 0 {
		return errors.New("no usable entries (not a block list?)")
	}
	os.MkdirAll(listsDir(), 0o755)
	tmp := filepath.Join(listsDir(), l.ID+".tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(listsDir(), l.ID+".txt"))
}

// refreshLists downloads lists that are missing or a day old (all when force),
// then rebuilds the rules. Runs in the background.
func refreshLists(cfg DNSConfig, force bool) {
	if !dnsb.loading.CompareAndSwap(false, true) {
		return
	}
	defer dnsb.loading.Store(false)
	errs := map[string]string{}
	for _, l := range cfg.Lists {
		st, err := os.Stat(filepath.Join(listsDir(), l.ID+".txt"))
		if !force && err == nil && time.Since(st.ModTime()) < 24*time.Hour {
			continue
		}
		if err := downloadList(l); err != nil {
			log.Printf("block list %s: %v", l.ID, err)
			errs[l.ID] = err.Error()
		}
	}
	buildRules(cfg, errs)
}

func buildRules(cfg DNSConfig, errs map[string]string) {
	r := dnsfilter.NewRules()
	status := map[string]DNSListStatus{}
	for _, l := range cfg.Lists {
		st := DNSListStatus{ID: l.ID, Name: l.Name, Error: errs[l.ID]}
		path := filepath.Join(listsDir(), l.ID+".txt")
		if f, err := os.Open(path); err == nil {
			st.Rules = r.AddList(l.Name, f)
			if fi, err := f.Stat(); err == nil {
				st.Updated = fi.ModTime().UnixMilli()
			}
			f.Close()
		} else if st.Error == "" {
			st.Error = "not downloaded yet"
		}
		status[l.ID] = st
	}
	r.Block(cfg.Block)
	r.Allow(cfg.Allow)
	dnsb.rules.Store(r)
	dnsb.mu.Lock()
	dnsb.lists = status
	dnsb.mu.Unlock()
	log.Printf("DNS block rules: %d", r.Len())
}

// removeOldLists deletes downloaded lists that are no longer chosen.
func removeOldLists(cfg DNSConfig) {
	keep := map[string]bool{}
	for _, l := range cfg.Lists {
		keep[l.ID+".txt"] = true
	}
	ents, _ := os.ReadDir(listsDir())
	for _, e := range ents {
		if !keep[e.Name()] {
			os.Remove(filepath.Join(listsDir(), e.Name()))
		}
	}
}

// ---------- the DNS server ----------

func decide(name string) (bool, string) {
	if name == selfTestName {
		return true, ""
	}
	if dnsb.paused.Load() > time.Now().UnixMilli() {
		return false, ""
	}
	return dnsb.rules.Load().Match(name)
}

func onQuery(name string, blocked bool, list string) {
	if name == selfTestName {
		return
	}
	dnsb.statMu.Lock()
	dnsb.queries++
	if blocked {
		dnsb.blocked++
		k := [2]string{name, list}
		if _, ok := dnsb.hits[k]; ok || len(dnsb.hits) < maxHitKeys {
			dnsb.hits[k]++
		}
	}
	dnsb.statMu.Unlock()
}

// onLookup is told by Windows which program looked up which name.
func onLookup(pid uint32, name string) {
	blocked, list := decide(strings.ToLower(strings.TrimSuffix(name, ".")))
	if !blocked || list == "" {
		return
	}
	netUsage.Lock()
	if netUsage.paths == nil {
		netUsage.paths = map[uint32]string{}
		netUsage.pathSeen = map[uint32]time.Time{}
	}
	app := pathOf(pid)
	netUsage.Unlock()
	k := [3]string{dnsfilter.Normalize(name), app, list}
	dnsb.statMu.Lock()
	if _, ok := dnsb.appHits[k]; ok || len(dnsb.appHits) < maxHitKeys {
		dnsb.appHits[k]++
	}
	dnsb.statMu.Unlock()
}

func currentUpstreams() []string {
	if p := dnsb.upstreams.Load(); p != nil && len(*p) > 0 {
		return *p
	}
	return fallbackDNS
}

func isLoopback(s string) bool {
	ip := net.ParseIP(s)
	return ip == nil || ip.IsLoopback() || ip.IsUnspecified()
}

// updateUpstreams works out where allowed lookups go: the adapters' previous
// fixed DNS servers, or what their network (DHCP) gives them now.
func updateUpstreams(saved []savedDNS) {
	var ups []string
	seen := map[string]bool{}
	add := func(list []string) {
		for _, a := range list {
			if !isLoopback(a) && !seen[a] {
				seen[a] = true
				ups = append(ups, a)
			}
		}
	}
	for _, sv := range saved {
		if len(sv.V4) > 0 {
			add(sv.V4)
		} else {
			add(dhcpServers(sv.GUID))
		}
		add(sv.V6)
	}
	dnsb.fallback.Store(len(ups) == 0)
	dnsb.upstreams.Store(&ups)
}

func splitServers(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
}

// dhcpServers reads the DNS servers the network gave an adapter.
func dhcpServers(guid string) []string {
	if !guidRe.MatchString(guid) {
		return nil
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\`+guid, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("DhcpNameServer")
	return splitServers(v)
}

var guidRe = regexp.MustCompile(`^\{[0-9A-Fa-f-]{36}\}$`)

// ---------- Windows adapter settings ----------

type adapterInfo struct {
	Index  int    `json:"index"`
	Alias  string `json:"alias"`
	GUID   string `json:"guid"`
	V4     string `json:"v4"`
	V6     string `json:"v6"`
	V4DHCP string `json:"v4dhcp"`
}

const listAdaptersPS = `$r = @(); foreach ($i in Get-NetIPInterface -AddressFamily IPv4 -ConnectionState Connected -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -notlike 'Loopback*' }) {
  $a = Get-NetAdapter -InterfaceIndex $i.InterfaceIndex -ErrorAction SilentlyContinue
  if (-not $a) { continue }
  $g = [string]$a.InterfaceGuid
  $p4 = Get-ItemProperty ('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $g) -ErrorAction SilentlyContinue
  $p6 = Get-ItemProperty ('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\' + $g) -ErrorAction SilentlyContinue
  $r += [pscustomobject]@{ index = [int]$i.InterfaceIndex; alias = [string]$i.InterfaceAlias; guid = $g; v4 = [string]$p4.NameServer; v6 = [string]$p6.NameServer; v4dhcp = [string]$p4.DhcpNameServer }
}
ConvertTo-Json -InputObject @($r) -Compress`

func listAdapters() ([]adapterInfo, error) {
	out, err := ps(listAdaptersPS, nil)
	if err != nil {
		return nil, err
	}
	var a []adapterInfo
	if err := json.Unmarshal([]byte(out), &a); err != nil {
		return nil, fmt.Errorf("adapter list: %w", err)
	}
	return a, nil
}

func pointsAtUs(a adapterInfo) bool {
	v4 := splitServers(a.V4)
	return len(v4) > 0 && v4[0] == "127.0.0.1"
}

func setAdapterDNS(index int, servers []string) error {
	_, err := ps(`Set-DnsClientServerAddress -InterfaceIndex ([int]$env:NW_IDX) -ServerAddresses ($env:NW_ADDRS -split ',')`,
		map[string]string{"IDX": fmt.Sprint(index), "ADDRS": strings.Join(servers, ",")})
	return err
}

func restoreAdapterDNS(sv savedDNS) error {
	if _, err := ps(`Set-DnsClientServerAddress -InterfaceIndex ([int]$env:NW_IDX) -ResetServerAddresses`, map[string]string{"IDX": fmt.Sprint(sv.Index)}); err != nil {
		return err
	}
	if static := append(append([]string{}, sv.V4...), sv.V6...); len(static) > 0 {
		return setAdapterDNS(sv.Index, static)
	}
	return nil
}

func flushDNSCache() { ps(`Clear-DnsClientCache`, nil) }

// pointAdapters points every connected adapter that isn't yet at the helper,
// remembering its previous setting. Returns whether anything changed.
func (s *server) pointAdapters(ours []string) (bool, error) {
	adapters, err := listAdapters()
	if err != nil {
		return false, err
	}
	known := map[int]bool{}
	for _, sv := range s.st.DNS.Saved {
		known[sv.Index] = true
	}
	changed := false
	for _, a := range adapters {
		if known[a.Index] || pointsAtUs(a) {
			continue
		}
		sv := savedDNS{Index: a.Index, Alias: a.Alias, GUID: a.GUID}
		for _, x := range splitServers(a.V4) {
			if !isLoopback(x) {
				sv.V4 = append(sv.V4, x)
			}
		}
		for _, x := range splitServers(a.V6) {
			if !isLoopback(x) {
				sv.V6 = append(sv.V6, x)
			}
		}
		// saved before changing anything, so a crash in between can still be undone
		s.st.DNS.Saved = append(s.st.DNS.Saved, sv)
		s.save()
		if err := setAdapterDNS(a.Index, ours); err != nil {
			s.st.DNS.Saved = s.st.DNS.Saved[:len(s.st.DNS.Saved)-1]
			s.save()
			return changed, fmt.Errorf("%s: %w", a.Alias, err)
		}
		log.Printf("DNS of adapter %d pointed at the helper", a.Index)
		changed = true
	}
	return changed, nil
}

// restoreAdapters puts every saved adapter setting back.
func (s *server) restoreAdapters() error {
	var firstErr error
	keep := s.st.DNS.Saved[:0]
	for _, sv := range s.st.DNS.Saved {
		if err := restoreAdapterDNS(sv); err != nil {
			log.Printf("restoring DNS of adapter %d: %v", sv.Index, err)
			if strings.Contains(err.Error(), "No MSFT_NetAdapter") || strings.Contains(err.Error(), "not found") {
				continue // the adapter is gone
			}
			if firstErr == nil {
				firstErr = err
			}
			keep = append(keep, sv)
			continue
		}
		log.Printf("DNS of adapter %d restored", sv.Index)
	}
	s.st.DNS.Saved = keep
	s.save()
	if len(keep) < cap(keep) {
		flushDNSCache()
	}
	return firstErr
}

// ---------- turning it on and off ----------

// startDNSServer opens port 53 on 127.0.0.1 (and ::1 when IPv6 works).
func startDNSServer() ([]string, error) {
	dnsb.mu.Lock()
	defer dnsb.mu.Unlock()
	if dnsb.srv != nil {
		return dnsb.ours(), nil
	}
	if dnsb.hits == nil {
		dnsb.hits = map[[2]string]int{}
		dnsb.appHits = map[[3]string]int{}
	}
	srv := &dnsfilter.Server{Decide: decide, Upstreams: currentUpstreams, OnQuery: onQuery}
	if err := srv.Listen([]string{"127.0.0.1:53"}); err != nil {
		dnsb.conflict = conflictName()
		if dnsb.conflict != "" {
			return nil, fmt.Errorf("another DNS filter (%s) is already using this PC's DNS port. Turn its DNS filtering off first, or keep using it instead", dnsb.conflict)
		}
		return nil, fmt.Errorf("another program is already using this PC's DNS port (53): %v", err)
	}
	v6 := &dnsfilter.Server{Decide: decide, Upstreams: currentUpstreams, OnQuery: onQuery}
	if v6.Listen([]string{"[::1]:53"}) == nil {
		dnsb.srv6 = v6
	}
	dnsb.srv = srv
	dnsb.conflict = ""
	return dnsb.ours(), nil
}

// ours lists the addresses Windows is pointed at.
func (d *dnsBlocker) ours() []string {
	if d.srv6 != nil {
		return []string{"127.0.0.1", "::1"}
	}
	return []string{"127.0.0.1"}
}

func stopDNSServer() {
	dnsb.mu.Lock()
	srv, w, v6 := dnsb.srv, dnsb.watch, dnsb.srv6
	dnsb.srv, dnsb.watch, dnsb.srv6 = nil, nil, nil
	dnsb.mu.Unlock()
	if srv != nil {
		srv.Close()
	}
	if v6 != nil {
		v6.Close()
	}
	if w != nil {
		w.Stop()
	}
}

// selfTest asks the helper's own DNS server a question it answers itself.
func selfTest() error {
	q := []byte{0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(selfTestName, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	var lastErr error
	for try := 0; try < 3; try++ { // some security software drops the first packet to a new port
		c, err := net.Dial("udp", "127.0.0.1:53")
		if err != nil {
			return err
		}
		c.SetDeadline(time.Now().Add(time.Second))
		c.Write(q)
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		c.Close()
		if err == nil && n >= 12 && buf[0] == 0xAB && buf[1] == 0xCD {
			return nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("unexpected answer")
	}
	return fmt.Errorf("the local DNS server doesn't answer: %v", lastErr)
}

// conflictName names a known DNS filter that is running, if any.
func conflictName() string {
	out, _ := ps(`Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(AdguardSvc|AdGuardHome|dnscrypt-proxy|Acrylic|technitium|YogaDNS|SimpleDnsCrypt|blocky|coredns)' } | Select-Object -First 1 -ExpandProperty ProcessName`, nil)
	switch n := strings.ToLower(out); {
	case n == "":
		return ""
	case strings.HasPrefix(n, "adguard"):
		return "AdGuard"
	default:
		return out
	}
}

// dnsOn turns blocking on. On any failure everything is put back.
func (s *server) dnsOn() error {
	if len(s.st.DNS.Config.Lists) == 0 && len(s.st.DNS.Config.Block) == 0 {
		return errors.New("choose at least one block list first")
	}
	if dnsb.rules.Load() == nil {
		buildRules(s.st.DNS.Config, nil)
	}
	ours, err := startDNSServer()
	if err != nil {
		return err
	}
	if err := selfTest(); err != nil {
		stopDNSServer()
		return err
	}
	other := conflictName() // e.g. AdGuard filtering through its own driver: both filters then apply
	dnsb.mu.Lock()
	dnsb.conflict = other
	dnsb.mu.Unlock()
	s.st.DNS.Enabled = true
	s.save()
	if _, err := s.pointAdapters(ours); err != nil {
		s.restoreAdapters()
		stopDNSServer()
		s.st.DNS.Enabled = false
		s.save()
		return fmt.Errorf("couldn't change the DNS setting of %v", err)
	}
	updateUpstreams(s.st.DNS.Saved)
	flushDNSCache()
	if w, err := etw.WatchDNS(onLookup); err == nil {
		dnsb.mu.Lock()
		dnsb.watch = w
		dnsb.mu.Unlock()
	} else {
		log.Printf("which-app attribution unavailable: %v", err)
	}
	go refreshLists(s.st.DNS.Config, false)
	log.Printf("DNS blocking on")
	return nil
}

// dnsOff turns blocking off and puts the previous DNS settings back.
func (s *server) dnsOff(keepEnabled bool) error {
	err := s.restoreAdapters()
	stopDNSServer()
	if !keepEnabled {
		s.st.DNS.Enabled = false
		s.st.DNS.PausedUntil = 0
		dnsb.paused.Store(0)
	}
	s.save()
	log.Printf("DNS blocking off (adapters restored: %v)", err == nil)
	return err
}

// dnsStart runs when the helper starts: blocking that was on comes back, and
// adapter settings left over from a crash are put back first.
func (s *server) dnsStart() {
	if len(s.st.DNS.Saved) > 0 {
		log.Printf("restoring DNS settings left from before")
		s.restoreAdapters()
	}
	dnsb.paused.Store(s.st.DNS.PausedUntil)
	if !s.st.DNS.Enabled {
		return
	}
	buildRules(s.st.DNS.Config, nil)
	if err := s.dnsOn(); err != nil {
		log.Printf("DNS blocking couldn't start: %v", err)
		dnsb.mu.Lock()
		dnsb.lastErr = err.Error()
		dnsb.mu.Unlock()
		s.st.DNS.Enabled = true // keep the user's choice; retried every minute
		s.save()
	}
}

// dnsTick runs every minute: new adapters are pointed at the helper, the
// DNS server is checked, lists are refreshed daily.
func (s *server) dnsTick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.st.DNS.Enabled {
		return
	}
	dnsb.mu.Lock()
	running := dnsb.srv != nil
	dnsb.mu.Unlock()
	if !running {
		if err := s.dnsOn(); err != nil {
			dnsb.mu.Lock()
			dnsb.lastErr = err.Error()
			dnsb.mu.Unlock()
		}
		return
	}
	if err := selfTest(); err != nil {
		log.Printf("DNS self-test failed, putting DNS settings back: %v", err)
		dnsb.mu.Lock()
		dnsb.lastErr = err.Error()
		dnsb.mu.Unlock()
		s.dnsOff(true)
		return
	}
	dnsb.mu.Lock()
	ours := dnsb.ours()
	dnsb.mu.Unlock()
	if _, err := s.pointAdapters(ours); err != nil {
		log.Printf("DNS: %v", err)
	}
	updateUpstreams(s.st.DNS.Saved)
	go refreshLists(s.st.DNS.Config, false)
}

func (s *server) dnsStatus() *DNSStatus {
	st := &DNSStatus{Enabled: s.st.DNS.Enabled, PausedUntil: dnsb.paused.Load(), Lists: []DNSListStatus{}, Adapters: []string{}, Upstreams: []string{}}
	if st.PausedUntil < time.Now().UnixMilli() {
		st.PausedUntil = 0
	}
	st.Rules = dnsb.rules.Load().Len()
	st.Loading = dnsb.loading.Load()
	dnsb.mu.Lock()
	st.Running = dnsb.srv != nil
	st.Watching = dnsb.watch != nil
	st.Error, st.Conflict = dnsb.lastErr, dnsb.conflict
	for _, l := range s.st.DNS.Config.Lists {
		if ls, ok := dnsb.lists[l.ID]; ok {
			st.Lists = append(st.Lists, ls)
		} else {
			st.Lists = append(st.Lists, DNSListStatus{ID: l.ID, Name: l.Name, Error: "not downloaded yet"})
		}
	}
	dnsb.mu.Unlock()
	for _, sv := range s.st.DNS.Saved {
		st.Adapters = append(st.Adapters, sv.Alias)
	}
	if st.Running {
		st.Upstreams = append(st.Upstreams, currentUpstreams()...)
		st.Fallback = dnsb.fallback.Load()
	}
	dnsb.statMu.Lock()
	st.Queries, st.Blocked = dnsb.queries, dnsb.blocked
	dnsb.statMu.Unlock()
	return st
}

// dnsDrain returns the counts since the last call.
func dnsDrain() *DNSStats {
	dnsb.statMu.Lock()
	defer dnsb.statMu.Unlock()
	st := &DNSStats{Queries: dnsb.queries - dnsb.lastQ, Blocked: dnsb.blocked - dnsb.lastB, Hits: []DNSHit{}, AppHits: []DNSHit{}}
	dnsb.lastQ, dnsb.lastB = dnsb.queries, dnsb.blocked
	for k, n := range dnsb.hits {
		st.Hits = append(st.Hits, DNSHit{Name: k[0], List: k[1], N: n})
	}
	for k, n := range dnsb.appHits {
		st.AppHits = append(st.AppHits, DNSHit{Name: k[0], App: k[1], List: k[2], N: n})
	}
	dnsb.hits = map[[2]string]int{}
	dnsb.appHits = map[[3]string]int{}
	sort.Slice(st.Hits, func(i, j int) bool { return st.Hits[i].N > st.Hits[j].N })
	return st
}
