package main

// PC-level firewall features: see which apps use the internet and where they
// connect, close connections, block or allow apps (temporarily or permanently),
// get told when a new app connects, and an optional strict "default deny" mode
// with a learning period and an automatic undo. Changes go through the elevated
// helper service (internal/helper); everything read-only works without it.

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luvariox/network-warden/internal/geo"
	"github.com/luvariox/network-warden/internal/helper"
	"github.com/luvariox/network-warden/internal/store"
	"github.com/luvariox/network-warden/internal/win"
)

// HelperStatus is shown on the dashboard.
type HelperStatus = helper.Status

var helperCache struct {
	sync.Mutex
	st helper.Status
	at time.Time
}

func helperStatus() HelperStatus {
	helperCache.Lock()
	defer helperCache.Unlock()
	if time.Since(helperCache.at) > 10*time.Second {
		helperCache.st, helperCache.at = helper.Query(), time.Now()
	}
	return helperCache.st
}

func invalidateHelper() {
	helperCache.Lock()
	helperCache.at = time.Time{}
	helperCache.Unlock()
}

// KnownApp is a program that has used the internet on this PC.
type KnownApp struct {
	Path      string `json:"path"`
	Name      string `json:"name"`
	FirstSeen int64  `json:"firstSeen"`
	LastSeen  int64  `json:"lastSeen"`
}

var fwApps struct {
	sync.Mutex
	m      map[string]*KnownApp // lower-case path -> app
	loaded bool
	dirty  bool
}

func (e *Engine) loadFwApps() {
	fwApps.Lock()
	defer fwApps.Unlock()
	if fwApps.loaded {
		return
	}
	fwApps.m = map[string]*KnownApp{}
	json.Unmarshal([]byte(e.store.GetMeta("fw_apps")), &fwApps.m)
	if fwApps.m == nil {
		fwApps.m = map[string]*KnownApp{}
	}
	fwApps.loaded = true
}

// firewallTick learns which apps use the internet (when the firewall features are on).
func (e *Engine) firewallTick(cfg *Config) {
	e.every("fwlearn", cfg.Firewall.Enabled, 30*time.Second, 10*time.Second, e.learnApps)
}

func (e *Engine) learnApps() {
	e.loadFwApps()
	conns, err := win.Connections()
	if err != nil {
		return
	}
	cfg := e.Config()
	now := time.Now().UnixMilli()
	baseline := cfg.Firewall.LearningUntil == 0 || now > cfg.Firewall.LearningUntil
	var fresh []KnownApp
	seenPID := map[uint32]bool{}
	fwApps.Lock()
	first := len(fwApps.m) == 0
	for _, c := range conns {
		if c.Proto != "tcp" || c.State != "established" || c.RemoteIP == "" || seenPID[c.PID] || c.PID == 0 || c.PID == 4 {
			continue
		}
		if ip := net.ParseIP(c.RemoteIP); ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		seenPID[c.PID] = true
		p := win.Process(c.PID)
		if p.Path == "" {
			continue
		}
		k := strings.ToLower(p.Path)
		if a := fwApps.m[k]; a != nil {
			a.LastSeen = now
			continue
		}
		a := &KnownApp{Path: p.Path, Name: p.Name, FirstSeen: now, LastSeen: now}
		fwApps.m[k] = a
		fwApps.dirty = true
		if !first && baseline {
			fresh = append(fresh, *a)
		}
	}
	var blob []byte
	if fwApps.dirty {
		blob, _ = json.Marshal(fwApps.m)
		fwApps.dirty = false
	}
	fwApps.Unlock()
	if blob != nil {
		e.store.SetMeta("fw_apps", string(blob))
	}
	for _, a := range fresh {
		e.addEvent(store.Event{Level: "info", Kind: "security", Layer: "security", Key: "app:" + strings.ToLower(a.Path),
			Title: "New app connected to the internet: " + appTitle(a.Path, a.Name), Detail: a.Path})
		if cfg.Firewall.AskNewApps {
			e.maybeNotify("newapp:"+strings.ToLower(a.Path), "firewall", "New app using the internet", appTitle(a.Path, a.Name)+"\nOpen the Firewall page to block it.", "warn")
		}
	}
}

func appTitle(path, name string) string {
	n := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	if n == "" {
		n = strings.TrimSuffix(name, ".exe")
	}
	return n
}

// ConnView is one connection on the Firewall page.
type ConnView struct {
	Proto      string `json:"proto"`
	LocalIP    string `json:"localIp"`
	LocalPort  int    `json:"localPort"`
	RemoteIP   string `json:"remoteIp"`
	RemotePort int    `json:"remotePort"`
	State      string `json:"state"`
	Org        string `json:"org,omitempty"`
	Country    string `json:"cc,omitempty"`
	Host       string `json:"host,omitempty"`
}

// AppConns groups connections by program.
type AppConns struct {
	Name    string     `json:"name"`
	Path    string     `json:"path"`
	PIDs    []uint32   `json:"pids"`
	Conns   []ConnView `json:"conns"`
	Listens int        `json:"listening"`
	System  bool       `json:"system"`
}

var liveTCP = map[string]bool{"established": true, "syn-sent": true, "syn-received": true, "close-wait": true}

var geoQueue = make(chan string, 256)
var geoOnce sync.Once

func queueGeo(ip string) {
	geoOnce.Do(func() {
		for i := 0; i < 4; i++ {
			go func() {
				for ip := range geoQueue {
					geo.Lookup(net.ParseIP(ip))
				}
			}()
		}
	})
	select {
	case geoQueue <- ip:
	default:
	}
}

func (e *Engine) connectionsView() []AppConns {
	conns, err := win.Connections()
	if err != nil {
		return nil
	}
	by := map[string]*AppConns{}
	queued := map[string]bool{}
	for _, c := range conns {
		if c.State == "listen" || (c.Proto == "udp" && c.RemoteIP == "") {
			p := win.Process(c.PID)
			k := strings.ToLower(p.Path + "|" + p.Name)
			if a := by[k]; a != nil {
				a.Listens++
			}
			continue
		}
		if c.Proto == "tcp" && !liveTCP[c.State] { // already closed (time-wait etc.)
			continue
		}
		ip := net.ParseIP(c.RemoteIP)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		p := win.Process(c.PID)
		k := strings.ToLower(p.Path + "|" + p.Name)
		a := by[k]
		if a == nil {
			name := p.Name
			if name == "" {
				name = "PID " + itoa(int(c.PID))
			}
			a = &AppConns{Name: name, Path: p.Path, System: c.PID == 4 || p.Path == "" || strings.HasPrefix(strings.ToLower(p.Path), strings.ToLower(os.Getenv("SystemRoot")))}
			by[k] = a
		}
		if !containsPID(a.PIDs, c.PID) {
			a.PIDs = append(a.PIDs, c.PID)
		}
		cv := ConnView{Proto: c.Proto, LocalIP: c.LocalIP, LocalPort: c.LocalPort, RemoteIP: c.RemoteIP, RemotePort: c.RemotePort, State: c.State}
		if geo.IsPrivate(ip) {
			cv.Org = "Local network"
		} else if info, ok := geo.Cached(ip); ok {
			cv.Org, cv.Country = geo.ShortOrgName(info.Name), info.Country
		} else if !queued[c.RemoteIP] {
			queued[c.RemoteIP] = true
			queueGeo(c.RemoteIP)
		}
		a.Conns = append(a.Conns, cv)
	}
	out := make([]AppConns, 0, len(by))
	for _, a := range by {
		if len(a.Conns) == 0 {
			continue
		}
		sort.Slice(a.Conns, func(i, j int) bool { return a.Conns[i].Org+a.Conns[i].RemoteIP < a.Conns[j].Org+a.Conns[j].RemoteIP })
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].System != out[j].System {
			return !out[i].System
		}
		return len(out[i].Conns) > len(out[j].Conns)
	})
	return out
}

func containsPID(l []uint32, p uint32) bool {
	for _, x := range l {
		if x == p {
			return true
		}
	}
	return false
}

func itoa(i int) string { return strconv.Itoa(i) }

func (e *Engine) registerFirewallRoutes(api, post func(string, http.HandlerFunc)) {
	api("/api/connections", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, e.connectionsView()) })
	api("/api/firewall/apps", func(w http.ResponseWriter, r *http.Request) {
		e.loadFwApps()
		fwApps.Lock()
		list := make([]KnownApp, 0, len(fwApps.m))
		for _, a := range fwApps.m {
			list = append(list, *a)
		}
		fwApps.Unlock()
		sort.Slice(list, func(i, j int) bool { return list[i].LastSeen > list[j].LastSeen })
		writeJSON(w, list)
	})
	api("/api/firewall/status", func(w http.ResponseWriter, r *http.Request) {
		invalidateHelper()
		st := helperStatus()
		var rules []helper.Rule
		if st.Running {
			if resp, err := helper.Call(helper.Request{Cmd: "list"}); err == nil {
				rules = resp.Rules
			}
		}
		writeJSON(w, map[string]any{"helper": st, "rules": rules, "elevated": win.IsElevated(), "helperVersion": helper.Version})
	})
	post("/api/helper/install", func(w http.ResponseWriter, r *http.Request) {
		sid, err := helper.CurrentUserSID()
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		exe, err := os.Executable()
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		// Windows shows its own administrator prompt here; the user approves it.
		if err := win.RunElevated(exe, "--helper install --user "+sid); err != nil {
			jsonErr(w, 409, "Windows didn't start the installer (the administrator prompt may have been declined)")
			return
		}
		invalidateHelper()
		e.addEvent(store.Event{Level: "info", Kind: "config", Layer: "security", Title: "Firewall helper install started"})
		writeJSON(w, map[string]bool{"ok": true})
	})
	post("/api/helper/uninstall", func(w http.ResponseWriter, r *http.Request) {
		exe, err := os.Executable()
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		if err := win.RunElevated(exe, "--helper uninstall"); err != nil {
			jsonErr(w, 409, "Windows didn't start the uninstaller (the administrator prompt may have been declined)")
			return
		}
		invalidateHelper()
		e.addEvent(store.Event{Level: "info", Kind: "config", Layer: "security", Title: "Firewall helper removal started", Detail: "All Network Warden firewall rules are removed and strict mode is turned off."})
		writeJSON(w, map[string]bool{"ok": true})
	})
	call := func(w http.ResponseWriter, req helper.Request, title string) {
		resp, err := helper.Call(req)
		if err != nil {
			jsonErr(w, 409, err.Error())
			return
		}
		invalidateHelper()
		if title != "" {
			e.addEvent(store.Event{Level: "info", Kind: "security", Layer: "security", Title: title})
		}
		writeJSON(w, resp)
	}
	post("/api/firewall/block", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Path    string
			Minutes int
		}
		if !readJSON(w, r, &in) {
			return
		}
		when := "permanently"
		if in.Minutes > 0 {
			when = "for " + humanDur(time.Duration(in.Minutes)*time.Minute)
		}
		call(w, helper.Request{Cmd: "block-app", Path: in.Path, Minutes: in.Minutes}, "Blocked "+appTitle(in.Path, "")+" "+when)
	})
	post("/api/firewall/allow", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Path string }
		if !readJSON(w, r, &in) {
			return
		}
		call(w, helper.Request{Cmd: "allow-app", Path: in.Path}, "Allowed "+appTitle(in.Path, ""))
	})
	post("/api/firewall/remove", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Rule string }
		if !readJSON(w, r, &in) {
			return
		}
		call(w, helper.Request{Cmd: "remove-rule", Rule: in.Rule}, "Removed firewall rule: "+strings.TrimPrefix(in.Rule, helper.RulePrefix))
	})
	post("/api/firewall/close", func(w http.ResponseWriter, r *http.Request) {
		var in ConnView
		if !readJSON(w, r, &in) {
			return
		}
		call(w, helper.Request{Cmd: "close-tcp", LocalIP: in.LocalIP, LocalPort: in.LocalPort, RemoteIP: in.RemoteIP, RemotePort: in.RemotePort}, "")
	})
	post("/api/firewall/strict", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ On bool }
		if !readJSON(w, r, &in) {
			return
		}
		if !in.On {
			call(w, helper.Request{Cmd: "strict-off"}, "Strict firewall mode turned off")
			return
		}
		e.loadFwApps()
		fwApps.Lock()
		var allow []string
		for _, a := range fwApps.m {
			allow = append(allow, a.Path)
		}
		fwApps.Unlock()
		call(w, helper.Request{Cmd: "strict-on", Allow: allow, RevertSec: 60}, "Strict firewall mode turned on (waiting for confirmation)")
	})
	post("/api/firewall/confirm", func(w http.ResponseWriter, r *http.Request) {
		call(w, helper.Request{Cmd: "confirm"}, "Strict firewall mode confirmed")
	})
	post("/api/firewall/restore", func(w http.ResponseWriter, r *http.Request) {
		call(w, helper.Request{Cmd: "restore"}, "All Network Warden firewall rules removed")
	})
}
