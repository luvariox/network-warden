package main

// DNS blocking on this PC (ads, trackers, malware, and optional categories).
// The helper service does the blocking so it keeps working while this window
// is closed; this side keeps the settings, shows what was blocked and which
// apps tried, and lets the user allow a site in one click.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/luvariox/network-warden/internal/dnsfilter"
	"github.com/luvariox/network-warden/internal/helper"
	"github.com/luvariox/network-warden/internal/store"
)

// DNSBlockCfg is the user's choice of block lists and their own names.
type DNSBlockCfg struct {
	Lists  []string     `json:"lists"`  // ids of built-in lists that are on
	Custom []CustomList `json:"custom"` // lists the user added by address
	Allow  []string     `json:"allow"`  // never blocked (with subdomains)
	Block  []string     `json:"block"`  // always blocked (with subdomains)
}

// CustomList is a block list the user added.
type CustomList struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	On   bool   `json:"on"`
}

// BlockListInfo is a built-in block list.
type BlockListInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Desc     string `json:"desc"`
	Category string `json:"category"` // ads | security | content
	URL      string `json:"url"`
	Source   string `json:"source"`
	Size     string `json:"size"`
}

var blockCatalogue = []BlockListInfo{
	{"adguard-dns", "Ads & trackers (recommended)", "Blocks ads and tracking on websites and in apps. Well maintained and careful not to break sites.", "ads",
		"https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", "AdGuard DNS filter", "~200,000 sites"},
	{"hagezi-light", "Ads & trackers, light", "A gentler list for when the recommended one breaks something you use.", "ads",
		"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt", "HaGeZi Light", "~90,000 sites"},
	{"hagezi-pro", "Ads & trackers, strict", "Blocks more, including some sites' own analytics. Occasionally breaks a site; use the allow list for those.", "ads",
		"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt", "HaGeZi Pro", "~240,000 sites"},
	{"oisd-small", "Ads & trackers (OISD)", "A popular list that aims to block ads without breaking anything.", "ads",
		"https://small.oisd.nl/", "OISD small", "~70,000 sites"},
	{"stevenblack", "Ads & malware (hosts file)", "The classic combined hosts file.", "ads",
		"https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "StevenBlack hosts", "~90,000 sites"},
	{"hagezi-tif-mini", "Malware, phishing & scams (recommended)", "Known dangerous sites: malware, phishing, scams, crypto-jacking.", "security",
		"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt", "HaGeZi Threat Intelligence (mini)", "~125,000 sites"},
	{"adult", "Adult sites", "Pornography and other adult content.", "content",
		"https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts", "StevenBlack porn extension", "~75,000 sites"},
	{"gambling", "Gambling sites", "Betting and online casinos.", "content",
		"https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts", "StevenBlack gambling extension", "~7,000 sites"},
	{"social", "Social media", "Facebook, Instagram, TikTok, X and others. Messenger and WhatsApp may stop working too.", "content",
		"https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts", "StevenBlack social extension", "~4,000 sites"},
}

var defaultBlockLists = []string{"adguard-dns", "hagezi-tif-mini"}

// helperDNSConfig turns the settings into what the helper downloads.
func helperDNSConfig(c DNSBlockCfg) helper.DNSConfig {
	out := helper.DNSConfig{Lists: []helper.DNSList{}, Allow: c.Allow, Block: c.Block}
	on := map[string]bool{}
	for _, id := range c.Lists {
		on[id] = true
	}
	for _, l := range blockCatalogue {
		if on[l.ID] {
			out.Lists = append(out.Lists, helper.DNSList{ID: l.ID, Name: l.Name, URL: l.URL})
		}
	}
	for i, l := range c.Custom {
		if l.On {
			out.Lists = append(out.Lists, helper.DNSList{ID: fmt.Sprintf("custom-%d", i+1), Name: l.Name, URL: l.URL})
		}
	}
	if out.Allow == nil {
		out.Allow = []string{}
	}
	if out.Block == nil {
		out.Block = []string{}
	}
	return out
}

// cleanDNSBlock validates and tidies the settings.
func cleanDNSBlock(c *DNSBlockCfg) error {
	known := map[string]bool{}
	for _, l := range blockCatalogue {
		known[l.ID] = true
	}
	ids := []string{}
	seen := map[string]bool{}
	for _, id := range c.Lists {
		if known[id] && !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	c.Lists = ids
	if len(c.Custom) > 10 {
		return fmt.Errorf("at most 10 lists of your own")
	}
	for i := range c.Custom {
		l := &c.Custom[i]
		l.Name, l.URL = strings.TrimSpace(l.Name), strings.TrimSpace(l.URL)
		if !strings.HasPrefix(l.URL, "https://") || len(l.URL) > 500 {
			return fmt.Errorf("a block list address must start with https:// (%q)", l.URL)
		}
		if l.Name == "" {
			l.Name = "Your list " + fmt.Sprint(i+1)
		}
		if len(l.Name) > 100 {
			l.Name = l.Name[:100]
		}
	}
	clean := func(in []string) ([]string, error) {
		out := []string{}
		seen := map[string]bool{}
		for _, d := range in {
			if strings.TrimSpace(d) == "" {
				continue
			}
			n := dnsfilter.Normalize(d)
			if n == "" {
				return nil, fmt.Errorf("%q isn't a website name (like ads.example.com)", d)
			}
			if !seen[n] {
				out = append(out, n)
				seen[n] = true
			}
		}
		if len(out) > 5000 {
			return nil, fmt.Errorf("at most 5000 names")
		}
		return out, nil
	}
	var err error
	if c.Allow, err = clean(c.Allow); err != nil {
		return err
	}
	c.Block, err = clean(c.Block)
	return err
}

func dnsConfigHash(c helper.DNSConfig) string {
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

// dnsHelper is replaced in tests.
var dnsHelper = helper.Call

// pushDNSConfig sends the settings to the helper when they changed.
func (e *Engine) pushDNSConfig(force bool) error {
	hc := helperDNSConfig(e.Config().DNSBlock)
	h := dnsConfigHash(hc)
	if !force && e.store.GetMeta("dnsblock_pushed") == h {
		return nil
	}
	if _, err := dnsHelper(helper.Request{Cmd: "dns-config", DNSConfig: &hc}); err != nil {
		return err
	}
	e.store.SetMeta("dnsblock_pushed", h)
	return nil
}

// pollDNSBlock stores the helper's blocking counts every minute.
func (e *Engine) pollDNSBlock() {
	if !helperCanCount(usageHelperStatus()) {
		return
	}
	if err := e.pushDNSConfig(false); err != nil {
		log.Printf("dns block settings: %v", err)
	}
	resp, err := dnsHelper(helper.Request{Cmd: "dns-stats"})
	if err != nil || resp.DNSStats == nil {
		return
	}
	st := resp.DNSStats
	if st.Queries == 0 && len(st.Hits) == 0 && len(st.AppHits) == 0 {
		return
	}
	var hits []store.BlockHit
	for _, h := range st.Hits {
		hits = append(hits, store.BlockHit{Name: h.Name, List: h.List, N: int64(h.N)})
	}
	for _, h := range st.AppHits {
		app := h.App
		if app == "" {
			app = "(ended process)"
		}
		hits = append(hits, store.BlockHit{Name: h.Name, App: app, List: h.List, N: int64(h.N)})
	}
	if err := e.store.AddBlockStats(time.Now(), int64(st.Queries), int64(st.Blocked), hits); err != nil {
		log.Printf("dns block stats: %v", err)
	}
}

// BlockedName is a blocked site on the Blocking page.
type BlockedName struct {
	Name string `json:"name"`
	List string `json:"list"`
	N    int64  `json:"n"`
}

// BlockingApp is an app that tried to reach blocked sites.
type BlockingApp struct {
	App   string        `json:"app"`
	Name  string        `json:"name"`
	N     int64         `json:"n"`
	Names []BlockedName `json:"names"` // its most-asked blocked sites
}

// BlockingView is what /api/dnsblock returns.
type BlockingView struct {
	Available bool              `json:"available"`
	Reason    string            `json:"reason,omitempty"`
	Status    *helper.DNSStatus `json:"status"`
	Config    DNSBlockCfg       `json:"config"`
	Catalogue []BlockListInfo   `json:"catalogue"`
	Queries   int64             `json:"queries"` // in the period
	Blocked   int64             `json:"blocked"`
	Days      [][3]int64        `json:"days"` // day, queries, blocked
	Top       []BlockedName     `json:"top"`
	Apps      []BlockingApp     `json:"apps"`
}

func (e *Engine) blockingView(days int) BlockingView {
	st := usageHelperStatus()
	v := BlockingView{Available: helperCanCount(st), Config: e.Config().DNSBlock, Catalogue: blockCatalogue, Days: [][3]int64{}, Top: []BlockedName{}, Apps: []BlockingApp{}}
	switch {
	case !st.Installed:
		v.Reason = "needs-helper"
	case !st.Running:
		v.Reason = "helper-stopped"
	case !v.Available:
		v.Reason = "helper-old"
	}
	if v.Available {
		if r, err := dnsHelper(helper.Request{Cmd: "dns-status"}); err == nil && r.DNS != nil {
			v.Status = r.DNS
			if v.Status.Lists == nil {
				v.Status.Lists = []helper.DNSListStatus{}
			}
			if v.Status.Adapters == nil {
				v.Status.Adapters = []string{}
			}
			if v.Status.Upstreams == nil {
				v.Status.Upstreams = []string{}
			}
		}
	}
	if days <= 0 {
		days = 1
	}
	since := time.Now().AddDate(0, 0, -(days - 1))
	if d, err := e.store.BlockDays(since); err == nil && d != nil {
		v.Days = d
		for _, x := range d {
			v.Queries += x[1]
			v.Blocked += x[2]
		}
	}
	hits, _ := e.store.BlockHits(since)
	v.Top, v.Apps = summarizeHits(hits)
	return v
}

// summarizeHits ranks blocked names and the apps that asked for them. Names
// come from Windows' per-app events when available (they include repeat
// lookups answered from Windows' cache), else from the DNS server.
func summarizeHits(hits []store.BlockHit) ([]BlockedName, []BlockingApp) {
	haveApps := false
	for _, h := range hits {
		if h.App != "" {
			haveApps = true
			break
		}
	}
	names := map[string]*BlockedName{}
	apps := map[string]*BlockingApp{}
	appNames := map[string]map[string]*BlockedName{}
	for _, h := range hits {
		if (h.App != "") != haveApps {
			continue
		}
		n := names[h.Name]
		if n == nil {
			n = &BlockedName{Name: h.Name, List: h.List}
			names[h.Name] = n
		}
		n.N += h.N
		if h.App == "" {
			continue
		}
		k := strings.ToLower(h.App)
		a := apps[k]
		if a == nil {
			a = &BlockingApp{App: h.App, Name: usageAppName(h.App)}
			apps[k] = a
			appNames[k] = map[string]*BlockedName{}
		}
		a.N += h.N
		an := appNames[k][h.Name]
		if an == nil {
			an = &BlockedName{Name: h.Name, List: h.List}
			appNames[k][h.Name] = an
		}
		an.N += h.N
	}
	top := make([]BlockedName, 0, len(names))
	for _, n := range names {
		top = append(top, *n)
	}
	sort.Slice(top, func(i, j int) bool { return top[i].N > top[j].N || top[i].N == top[j].N && top[i].Name < top[j].Name })
	if len(top) > 100 {
		top = top[:100]
	}
	out := make([]BlockingApp, 0, len(apps))
	for k, a := range apps {
		for _, n := range appNames[k] {
			a.Names = append(a.Names, *n)
		}
		sort.Slice(a.Names, func(i, j int) bool {
			return a.Names[i].N > a.Names[j].N || a.Names[i].N == a.Names[j].N && a.Names[i].Name < a.Names[j].Name
		})
		if len(a.Names) > 10 {
			a.Names = a.Names[:10]
		}
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N > out[j].N || out[i].N == out[j].N && out[i].Name < out[j].Name })
	if len(out) > 50 {
		out = out[:50]
	}
	return top, out
}

// saveDNSBlock stores new settings without restarting the monitoring.
func (e *Engine) saveDNSBlock(c DNSBlockCfg) error {
	if err := cleanDNSBlock(&c); err != nil {
		return err
	}
	cfg := e.Config()
	cfg.DNSBlock = c
	if err := cfg.validate(); err != nil {
		return err
	}
	if err := saveConfig(e.cfgPath, cfg); err != nil {
		return err
	}
	e.mu.Lock()
	e.cfg.DNSBlock = cfg.DNSBlock
	e.mu.Unlock()
	return nil
}

func (e *Engine) registerDNSBlockRoutes(api, post func(string, http.HandlerFunc)) {
	api("/api/dnsblock", func(w http.ResponseWriter, r *http.Request) {
		days := 1
		fmt.Sscan(r.URL.Query().Get("days"), &days)
		if days > 400 {
			days = 400
		}
		writeJSON(w, e.blockingView(days))
	})
	call := func(w http.ResponseWriter, req helper.Request) bool {
		if !helperCanCount(usageHelperStatus()) {
			jsonErr(w, 409, "DNS blocking needs the helper service (install or update it on the Firewall page)")
			return false
		}
		if _, err := dnsHelper(req); err != nil {
			jsonErr(w, 409, err.Error())
			return false
		}
		return true
	}
	push := func(w http.ResponseWriter) bool {
		if !helperCanCount(usageHelperStatus()) {
			return true // saved; sent when the helper is there
		}
		if err := e.pushDNSConfig(true); err != nil {
			jsonErr(w, 409, err.Error())
			return false
		}
		return true
	}
	post("/api/dnsblock/settings", func(w http.ResponseWriter, r *http.Request) {
		var c DNSBlockCfg
		if !readJSON(w, r, &c) {
			return
		}
		if err := e.saveDNSBlock(c); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		if push(w) {
			writeJSON(w, e.blockingView(1))
		}
	})
	post("/api/dnsblock/allow", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Name string }
		if !readJSON(w, r, &in) {
			return
		}
		n := dnsfilter.Normalize(in.Name)
		if n == "" {
			jsonErr(w, 400, "not a website name")
			return
		}
		c := e.Config().DNSBlock
		c.Allow = append(c.Allow, n)
		c.Block = without(c.Block, n)
		if err := e.saveDNSBlock(c); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		if push(w) {
			e.addEvent(store.Event{Level: "info", Kind: "security", Layer: "security", Title: "Allowed " + n + " (DNS blocking)"})
			writeJSON(w, map[string]any{"ok": true})
		}
	})
	post("/api/dnsblock/on", func(w http.ResponseWriter, r *http.Request) {
		if !push(w) {
			return
		}
		if call(w, helper.Request{Cmd: "dns-on"}) {
			e.addEvent(store.Event{Level: "info", Kind: "security", Layer: "security", Title: "DNS blocking turned on"})
			writeJSON(w, e.blockingView(1))
		}
	})
	post("/api/dnsblock/off", func(w http.ResponseWriter, r *http.Request) {
		if call(w, helper.Request{Cmd: "dns-off"}) {
			e.addEvent(store.Event{Level: "info", Kind: "security", Layer: "security", Title: "DNS blocking turned off"})
			writeJSON(w, e.blockingView(1))
		}
	})
	post("/api/dnsblock/pause", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Minutes int }
		if !readJSON(w, r, &in) {
			return
		}
		if in.Minutes < 0 || in.Minutes > 24*60 {
			jsonErr(w, 400, "invalid pause")
			return
		}
		if call(w, helper.Request{Cmd: "dns-pause", PauseSec: in.Minutes * 60}) {
			writeJSON(w, e.blockingView(1))
		}
	})
	post("/api/dnsblock/update", func(w http.ResponseWriter, r *http.Request) {
		if push(w) && call(w, helper.Request{Cmd: "dns-update"}) {
			writeJSON(w, map[string]any{"ok": true})
		}
	})
	post("/api/dnsblock/check", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Name string }
		if !readJSON(w, r, &in) {
			return
		}
		if !helperCanCount(usageHelperStatus()) {
			jsonErr(w, 409, "needs the helper service")
			return
		}
		resp, err := dnsHelper(helper.Request{Cmd: "dns-check", Name: in.Name})
		if err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]any{"name": dnsfilter.Normalize(in.Name), "blocked": resp.Blocked, "list": resp.List})
	})
}

func without(list []string, s string) []string {
	out := list[:0:0]
	for _, x := range list {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}
