package main

// Data use per app, and where it goes. The helper counts bytes per program and
// remote address; this side sorts each address into:
//   - isp:     inside your ISP's own network, including caches it hosts
//              (Google, Facebook, Akamai… servers placed at the ISP)
//   - country: elsewhere in your country, usually via the local exchange (BDIX in Bangladesh)
//   - intl:    abroad
//   - lan:     your own network (PC to PC, printer, router)
// using address lists for your ISP and your country, downloaded once a day.
// No destination is looked up online. Only daily totals per app are kept.

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luvariox/network-warden/internal/geo"
	"github.com/luvariox/network-warden/internal/helper"
	"github.com/luvariox/network-warden/internal/store"
)

// Destination classes.
const (
	classISP     = "isp"
	classCountry = "country"
	classIntl    = "intl"
	classLAN     = "lan"
	classUnknown = "unknown"
)

var usageRanges struct {
	sync.RWMutex
	asn, cc     string
	isp, nation *geo.PrefixSet
	loadedAt    time.Time
}

// helperMinVersion is the first helper that can count data per app.
const helperMinVersion = "4"

func helperCanCount(st helper.Status) bool {
	have, err1 := strconv.Atoi(st.Version)
	need, _ := strconv.Atoi(helperMinVersion)
	return st.Running && err1 == nil && have >= need
}

type prefixCache struct {
	Key      string   `json:"key"`
	Prefixes []string `json:"prefixes"`
	At       int64    `json:"at"`
}

// loadRanges makes sure the ISP and country lists match the current network,
// from the saved copy or (at most daily) from RIPEstat.
func (e *Engine) loadRanges(force bool) {
	e.mu.RLock()
	asn, cc := e.net.ASN, e.net.Country
	e.mu.RUnlock()
	if asn == "" && cc == "" {
		return
	}
	usageRanges.RLock()
	fresh := usageRanges.asn == asn && usageRanges.cc == cc && time.Since(usageRanges.loadedAt) < 24*time.Hour
	usageRanges.RUnlock()
	if fresh && !force {
		return
	}
	fetched := false
	get := func(key string, fetch func() ([]string, error)) *geo.PrefixSet {
		var c prefixCache
		_ = json.Unmarshal([]byte(e.store.GetMeta("prefixes:"+key)), &c)
		if !force && c.Key == key && len(c.Prefixes) > 0 && time.Since(time.UnixMilli(c.At)) < 24*time.Hour {
			return geo.NewPrefixSet(c.Prefixes)
		}
		fetched = true
		p, err := fetch()
		if err != nil || len(p) == 0 {
			if c.Key == key && len(c.Prefixes) > 0 { // keep using the older copy
				return geo.NewPrefixSet(c.Prefixes)
			}
			log.Printf("address list %s: %v", key, err)
			return nil
		}
		b, _ := json.Marshal(prefixCache{Key: key, Prefixes: p, At: time.Now().UnixMilli()})
		e.store.SetMeta("prefixes:"+key, string(b))
		return geo.NewPrefixSet(p)
	}
	var isp, nation *geo.PrefixSet
	if asn != "" {
		isp = get("as"+asn, func() ([]string, error) { return geo.AnnouncedPrefixes(asn) })
	}
	if cc != "" {
		nation = get("cc"+cc, func() ([]string, error) { return geo.CountryPrefixes(cc) })
	}
	if fetched {
		e.usage.Add("checks", 300<<10)
	}
	at := time.Now()
	if (asn != "" && isp == nil) || (cc != "" && nation == nil) {
		at = at.Add(-23 * time.Hour) // a list is missing: try again in an hour
	}
	usageRanges.Lock()
	usageRanges.asn, usageRanges.cc, usageRanges.isp, usageRanges.nation, usageRanges.loadedAt = asn, cc, isp, nation, at
	usageRanges.Unlock()
}

// classifyIP sorts a remote address into a destination class.
func classifyIP(ip net.IP, isp, nation *geo.PrefixSet) string {
	switch {
	case ip == nil:
		return classUnknown
	case ip.IsLoopback(), ip.IsPrivate(), ip.IsLinkLocalUnicast(), ip.IsMulticast(), ip.IsUnspecified(), geo.IsPrivate(ip):
		return classLAN
	case isp.Contains(ip):
		return classISP
	case nation.Contains(ip):
		return classCountry
	case isp.Len() == 0 && nation.Len() == 0:
		return classUnknown // the address lists aren't available yet
	}
	return classIntl
}

type usageKey struct{ app, class string }

// pollAppUsage collects the helper's counts every 15 seconds.
// replaced in tests
var (
	usageHelperStatus = helperStatus
	usageHelperCall   = helper.Call
)

func (e *Engine) pollAppUsage() {
	if !helperCanCount(usageHelperStatus()) {
		return
	}
	resp, err := usageHelperCall(helper.Request{Cmd: "net-usage"})
	if err != nil {
		e.mu.Lock()
		e.appUsageErr = err.Error()
		e.mu.Unlock()
		return
	}
	e.loadRanges(false)
	usageRanges.RLock()
	isp, nation := usageRanges.isp, usageRanges.nation
	usageRanges.RUnlock()
	sums := map[usageKey][2]int64{}
	for _, u := range resp.Usage {
		class := classUnknown
		if u.IP != "" {
			ip := net.ParseIP(u.IP)
			if ip != nil && ip.IsLoopback() {
				continue // between programs on this PC: never touches the network
			}
			class = classifyIP(ip, isp, nation)
		}
		app := u.Path
		if app == "" {
			app = "(ended process)"
		}
		k := usageKey{app, class}
		v := sums[k]
		v[0] += int64(u.In)
		v[1] += int64(u.Out)
		sums[k] = v
	}
	netKey := e.netKey()
	now := time.Now()
	for k, v := range sums {
		if v[0] == 0 && v[1] == 0 {
			continue
		}
		if err := e.store.AddAppUsage(netKey, k.app, k.class, now, v[0], v[1]); err != nil {
			log.Printf("app usage: %v", err)
		}
	}
	e.mu.Lock()
	e.appUsageErr = ""
	e.appUsageAt = now
	e.mu.Unlock()
}

// AppUsageItem is one app on the Data usage page.
type AppUsageItem struct {
	App     string           `json:"app"` // program path
	Name    string           `json:"name"`
	Rx      int64            `json:"rx"`
	Tx      int64            `json:"tx"`
	ByClass map[string]int64 `json:"byClass"` // bytes (both directions) per destination class
}

// AppUsageView is what /api/usage/apps returns.
type AppUsageView struct {
	Available bool             `json:"available"` // the helper can count
	Enabled   bool             `json:"enabled"`
	Reason    string           `json:"reason,omitempty"` // why it isn't available
	Since     int64            `json:"since"`
	Apps      []AppUsageItem   `json:"apps"`
	Totals    map[string]int64 `json:"totals"` // per class
	Days      []DayUsage       `json:"days"`
	Ranges    string           `json:"ranges,omitempty"` // which address lists are in use
	LastAt    int64            `json:"lastAt,omitempty"`
}

// DayUsage is the total per destination class for one day.
type DayUsage struct {
	Day     int64            `json:"day"`
	ByClass map[string]int64 `json:"byClass"`
}

func (e *Engine) appUsageView(days int, netKey string) AppUsageView {
	cfg := e.Config()
	st := usageHelperStatus()
	v := AppUsageView{Enabled: cfg.Checks.AppUsage, Available: helperCanCount(st), Totals: map[string]int64{}, Apps: []AppUsageItem{}, Days: []DayUsage{}}
	switch {
	case !st.Installed:
		v.Reason = "needs-helper"
	case !st.Running:
		v.Reason = "helper-stopped"
	case !v.Available:
		v.Reason = "helper-old"
	}
	if days <= 0 {
		days = 1
	}
	now := time.Now()
	y, m, d := now.Date()
	since := time.Date(y, m, d, 0, 0, 0, 0, now.Location()).AddDate(0, 0, -(days - 1))
	v.Since = since.UnixMilli()
	rows, _ := e.store.AppUsage(netKey, since)
	apps := map[string]*AppUsageItem{}
	dayMap := map[int64]map[string]int64{}
	for _, r := range rows {
		a := apps[strings.ToLower(r.App)]
		if a == nil {
			a = &AppUsageItem{App: r.App, Name: usageAppName(r.App), ByClass: map[string]int64{}}
			apps[strings.ToLower(r.App)] = a
		}
		a.Rx += r.Rx
		a.Tx += r.Tx
		a.ByClass[r.Class] += r.Rx + r.Tx
		v.Totals[r.Class] += r.Rx + r.Tx
		if dayMap[r.Day] == nil {
			dayMap[r.Day] = map[string]int64{}
		}
		dayMap[r.Day][r.Class] += r.Rx + r.Tx
	}
	for _, a := range apps {
		v.Apps = append(v.Apps, *a)
	}
	sort.Slice(v.Apps, func(i, j int) bool { return v.Apps[i].Rx+v.Apps[i].Tx > v.Apps[j].Rx+v.Apps[j].Tx })
	for d, c := range dayMap {
		v.Days = append(v.Days, DayUsage{Day: d, ByClass: c})
	}
	sort.Slice(v.Days, func(i, j int) bool { return v.Days[i].Day < v.Days[j].Day })
	usageRanges.RLock()
	if usageRanges.isp.Len() > 0 || usageRanges.nation.Len() > 0 {
		v.Ranges = fmt.Sprintf("%d address ranges for your ISP, %d for %s", usageRanges.isp.Len(), usageRanges.nation.Len(), nonEmpty(geo.CountryName(usageRanges.cc), usageRanges.cc))
	}
	usageRanges.RUnlock()
	e.mu.RLock()
	if !e.appUsageAt.IsZero() {
		v.LastAt = e.appUsageAt.UnixMilli()
	}
	e.mu.RUnlock()
	return v
}

// usageAppName is a friendly name for a program path.
func usageAppName(p string) string {
	switch {
	case strings.HasPrefix(p, "Windows ("), strings.HasPrefix(p, "("):
		return p
	case strings.EqualFold(filepathBase(p), "svchost.exe"):
		return "Windows services (svchost)"
	}
	return appTitle(p, "")
}

func filepathBase(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// checkUnusualUsage flags an app that used far more data today than it usually
// does (at least 1 GB, and three times its usual day). Once per app per day.
func (e *Engine) checkUnusualUsage() {
	now := time.Now()
	y, m, d := now.Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, now.Location())
	rows, err := e.store.AppUsage("", today.AddDate(0, 0, -14))
	if err != nil {
		return
	}
	for _, u := range unusualApps(rows, today.UnixMilli()) {
		key := "usage:" + strings.ToLower(u.app) + ":" + today.Format("2006-01-02")
		if e.store.GetMeta(key) != "" {
			continue
		}
		e.store.SetMeta(key, "1")
		name := usageAppName(u.app)
		detail := fmt.Sprintf("%s used %s today; it usually uses about %s a day.", name, humanBytes(u.today), humanBytes(u.usual))
		e.addEvent(store.Event{Level: "warn", Kind: "usage", Layer: "other", Title: "Unusual data use: " + name, Detail: detail + "\n" + u.app})
		e.maybeNotify("usage:"+strings.ToLower(u.app), "usage", "Unusual data use: "+name, detail, "warn")
	}
}

type unusual struct {
	app          string
	today, usual int64
}

// unusualApps needs at least 5 earlier days of history for an app.
func unusualApps(rows []store.AppUsageRow, today int64) []unusual {
	type acc struct {
		today int64
		days  map[int64]int64
		path  string
	}
	m := map[string]*acc{}
	for _, r := range rows {
		k := strings.ToLower(r.App)
		a := m[k]
		if a == nil {
			a = &acc{days: map[int64]int64{}, path: r.App}
			m[k] = a
		}
		if r.Day >= today {
			a.today += r.Rx + r.Tx
		} else {
			a.days[r.Day] += r.Rx + r.Tx
		}
	}
	var out []unusual
	for _, a := range m {
		if len(a.days) < 5 {
			continue
		}
		var sum int64
		for _, v := range a.days {
			sum += v
		}
		usual := sum / int64(len(a.days))
		if a.today >= 1<<30 && a.today > 3*usual {
			out = append(out, unusual{a.path, a.today, usual})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].today > out[j].today })
	return out
}

func humanBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.0f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d B", b)
}

func (e *Engine) registerUsageRoutes(api func(string, http.HandlerFunc)) {
	api("/api/usage/apps", func(w http.ResponseWriter, r *http.Request) {
		days, _ := strconv.Atoi(r.URL.Query().Get("days"))
		if days > 400 {
			days = 400
		}
		writeJSON(w, e.appUsageView(days, r.URL.Query().Get("network")))
	})
}
