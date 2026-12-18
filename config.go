package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/luvariox/network-warden/internal/alert"
)

// Group is a set of targets probed on the same interval. Role drives diagnosis.
type Group struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Role        string  `json:"role"` // lan | isp | domestic | upstream | edge | dns | web | region | cloud | service | game
	Enabled     bool    `json:"enabled"`
	IntervalSec float64 `json:"intervalSec"`
}

// Target is one thing we measure.
type Target struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Group    string `json:"group"`
	Method   string `json:"method"` // icmp | tcp | dns | http | udp
	Host     string `json:"host"`
	Port     int    `json:"port,omitempty"`
	Expect   int    `json:"expect,omitempty"`
	Enabled  bool   `json:"enabled"`
	Tier     int    `json:"tier,omitempty"` // 1 = in every preset … 4 = Hardcore only; 0 = user-added
	SteamPop string `json:"steamPop,omitempty"`
	Auto     bool   `json:"auto,omitempty"`   // generated at runtime, not saved
	Pinned   bool   `json:"pinned,omitempty"` // auto-discovered target the user chose to keep
	Note     string `json:"note,omitempty"`
}

// PeriodicCheck is an on/off check with an interval.
type PeriodicCheck struct {
	Enabled     bool `json:"enabled"`
	IntervalMin int  `json:"intervalMin"`
}

// ChecksCfg toggles the background checks.
type ChecksCfg struct {
	Adapter        bool          `json:"adapter"`
	WiFi           bool          `json:"wifi"`
	PublicIP       PeriodicCheck `json:"publicIP"`
	NAT            PeriodicCheck `json:"nat"`
	MTU            PeriodicCheck `json:"mtu"`
	IPv6           PeriodicCheck `json:"ipv6"`
	DNSHijack      PeriodicCheck `json:"dnsHijack"`
	Captive        PeriodicCheck `json:"captive"`
	DoH            PeriodicCheck `json:"doh"`
	Apps           PeriodicCheck `json:"apps"`
	StatusPages    PeriodicCheck `json:"statusPages"`
	Traceroute     PeriodicCheck `json:"traceroute"`
	TraceOnIssue   bool          `json:"traceOnIssue"`
	MTR            bool          `json:"mtr"`
	MTRIntervalSec int           `json:"mtrIntervalSec"`
	CountryTargets bool          `json:"countryTargets"`
	AutoGateway    bool          `json:"autoGateway"`
	AutoISPHop     bool          `json:"autoIspHop"`
	AutoSysDNS     bool          `json:"autoSystemDns"`
	SteamUpdate    bool          `json:"steamUpdate"`
	ThisPC         bool          `json:"thisPc"`      // "is it this PC?" checks
	AppUsage       bool          `json:"appUsage"`    // data use per app (needs the helper)
	RouterBrand    bool          `json:"routerBrand"` // name networks after the router's brand (downloads the device-maker list)
}

// SpeedCfg configures speed tests.
type SpeedCfg struct {
	Mode          string  `json:"mode"` // quick | standard | full
	Scheduled     bool    `json:"scheduled"`
	IntervalHours int     `json:"intervalHours"`
	PlanDownMbps  float64 `json:"planDownMbps"`
	PlanUpMbps    float64 `json:"planUpMbps"`
	MonthlyCapMB  float64 `json:"monthlyCapMB"` // 0 = no cap
	MaxTestMB     float64 `json:"maxTestMB"`    // per test: 0 = automatic by test type, -1 = no limit
	SkipOnMetered bool    `json:"skipOnMetered"`
	AllowMLab     bool    `json:"allowMLab"`
	Streams       int     `json:"streams"` // 0 = auto
	PhaseSec      int     `json:"phaseSec"`
}

// Thresholds decide when something counts as degraded.
type Thresholds struct {
	WindowSec     int     `json:"windowSec"`
	LossWarn      float64 `json:"lossWarn"`
	LossBad       float64 `json:"lossBad"`
	JitterWarn    float64 `json:"jitterWarn"`
	JitterBad     float64 `json:"jitterBad"`
	LatFactorWarn float64 `json:"latFactorWarn"`
	LatAddWarnMs  float64 `json:"latAddWarnMs"`
	LatFactorBad  float64 `json:"latFactorBad"`
	LatAddBadMs   float64 `json:"latAddBadMs"`
	PersistSec    int     `json:"persistSec"`
	ClearSec      int     `json:"clearSec"`
}

// NotifyCfg controls Windows notifications and which categories alert at all.
type NotifyCfg struct {
	Enabled     bool            `json:"enabled"` // Windows notifications
	OnRecovery  bool            `json:"onRecovery"`
	Categories  map[string]bool `json:"categories"`
	QuietHours  bool            `json:"quietHours"`
	QuietStart  string          `json:"quietStart"`
	QuietEnd    string          `json:"quietEnd"`
	CooldownMin int             `json:"cooldownMin"`
	Channels    []alert.Channel `json:"channels"`
	WeeklySum   bool            `json:"weeklySummary"`
}

// AlertCategories lists every alert category with a friendly label.
var AlertCategories = []struct{ ID, Label string }{
	{"outage", "Internet outages"}, {"local", "This PC, Wi-Fi & router"}, {"isp", "ISP, DNS & websites"},
	{"regions", "International routes"}, {"apps", "Apps (Discord, WhatsApp…)"}, {"games", "Game servers"},
	{"changes", "Network changes (IP, route, NAT)"}, {"devices", "Devices joining/leaving"},
	{"firewall", "Firewall (new apps, blocks)"}, {"speed", "Speed test results"}, {"summary", "Weekly summary"},
	{"usage", "Unusual data use by an app"},
}

// NetworkPrefs are the user's choices for one network (home, office…).
type NetworkPrefs struct {
	Name         string     `json:"name,omitempty"` // custom display name
	Kind         string     `json:"kind"`           // home | office | public | other
	Watch        bool       `json:"watch"`          // network watch (devices) — off by default
	RouterAccess bool       `json:"routerAccess"`
	Router       RouterPref `json:"router"`
	SpeedPlan    float64    `json:"speedPlanMbps,omitempty"` // older versions; moved into Plan.DownMbps
	Plan         ISPPlan    `json:"plan"`
}

// ISPPlan is what the user pays for on a network. Every field is optional: blank
// (zero) means "I don't know", and reports then show measured values without
// pass/fail. Kept generic for any country and ISP.
type ISPPlan struct {
	ISP        string  `json:"isp,omitempty"`
	Name       string  `json:"name,omitempty"`       // package name
	CustomerID string  `json:"customerId,omitempty"` // shown in reports for complaints (hidden in privacy mode)
	DownMbps   float64 `json:"downMbps,omitempty"`
	UpMbps     float64 `json:"upMbps,omitempty"`
	Contention int     `json:"contention,omitempty"` // 8 means 1:8 (a guaranteed floor of speed/8)
	LocalMbps  float64 `json:"localMbps,omitempty"`  // promised speed inside the country (local exchange, e.g. BDIX)
	CacheMbps  float64 `json:"cacheMbps,omitempty"`  // promised speed to caches (YouTube, Facebook, game downloads)
	UptimePct  float64 `json:"uptimePct,omitempty"`  // promised availability, e.g. 99.5
	Price      float64 `json:"price,omitempty"`      // per month
	Currency   string  `json:"currency,omitempty"`
	IPv4       string  `json:"ipv4,omitempty"`    // public | shared (CGNAT) | ""
	IPv6       string  `json:"ipv6,omitempty"`    // static | dynamic | none | ""
	Support    string  `json:"support,omitempty"` // support email or phone, for the complaint draft
}

// FloorMbps is the guaranteed minimum download for a contention ratio (0 = unknown).
func (p ISPPlan) FloorMbps() float64 {
	if p.DownMbps <= 0 || p.Contention <= 0 {
		return 0
	}
	return p.DownMbps / float64(p.Contention)
}

func clampF(v *float64, lo, hi float64) {
	if *v < lo || math.IsNaN(*v) {
		*v = lo
	}
	if *v > hi {
		*v = hi
	}
}

func (p *ISPPlan) clean() {
	trim := func(s *string, n int) {
		*s = strings.TrimSpace(*s)
		if len(*s) > n {
			*s = (*s)[:n]
		}
	}
	trim(&p.ISP, 80)
	trim(&p.Name, 80)
	trim(&p.CustomerID, 60)
	trim(&p.Currency, 8)
	trim(&p.Support, 120)
	clampF(&p.DownMbps, 0, 100000)
	clampF(&p.UpMbps, 0, 100000)
	clampF(&p.LocalMbps, 0, 100000)
	clampF(&p.CacheMbps, 0, 100000)
	clampF(&p.UptimePct, 0, 100)
	clampF(&p.Price, 0, 1e9)
	if p.Contention < 0 || p.Contention > 1000 {
		p.Contention = 0
	}
	if p.IPv4 != "public" && p.IPv4 != "shared" {
		p.IPv4 = ""
	}
	if p.IPv6 != "static" && p.IPv6 != "dynamic" && p.IPv6 != "none" {
		p.IPv6 = ""
	}
}

// RouterPref holds router access settings (credentials are encrypted with DPAPI).
type RouterPref struct {
	Type     string `json:"type"` // openwrt | tplink-archer | omada | deco
	Address  string `json:"address"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"` // DPAPI-encrypted, base64 ("dpapi:" prefix)
	Insecure bool   `json:"insecureTLS"`        // self-signed router certificates
	SiteID   string `json:"siteId,omitempty"`   // Omada
	ClientID string `json:"clientId,omitempty"` // Omada Open API
	Syslog   bool   `json:"syslog"`             // receive DNS logs via syslog
}

// FirewallCfg configures the PC firewall features.
type FirewallCfg struct {
	Enabled       bool     `json:"enabled"`
	Mode          string   `json:"mode"` // watch | ask | strict
	AskNewApps    bool     `json:"askNewApps"`
	Blocklists    []string `json:"blocklists"`
	LearningUntil int64    `json:"learningUntil,omitempty"`
}

// Config is everything the user can change.
type Config struct {
	Version              int                     `json:"version"`
	SetupDone            bool                    `json:"setupDone"`
	DashboardPort        int                     `json:"dashboardPort"`
	OpenDashboardOnStart bool                    `json:"openDashboardOnStart"`
	StartWithWindows     bool                    `json:"startWithWindows"`
	Preset               string                  `json:"preset"`
	AutoBoost            bool                    `json:"autoBoost"`
	Retention            Retention               `json:"retention"`
	Notify               NotifyCfg               `json:"notify"`
	Thresholds           Thresholds              `json:"thresholds"`
	Checks               ChecksCfg               `json:"checks"`
	Speed                SpeedCfg                `json:"speed"`
	Groups               []Group                 `json:"groups"`
	Targets              []Target                `json:"targets"`
	Apps                 map[string]bool         `json:"apps"` // app checks on/off
	Networks             map[string]NetworkPrefs `json:"networks"`
	CountryOverride      string                  `json:"countryOverride,omitempty"`
	HiddenAuto           []string                `json:"hiddenAuto,omitempty"` // auto targets the user removed
	Firewall             FirewallCfg             `json:"firewall"`
	DNSBlock             DNSBlockCfg             `json:"dnsBlock"`
	Privacy              PrivacyCfg              `json:"privacy"`
	Dashboard            DashboardCfg            `json:"dashboard"`
	UpdateCheck          bool                    `json:"updateCheck"`
	OutsideChecks        bool                    `json:"outsideChecks"` // Globalping checks of failing servers
	Metrics              bool                    `json:"metrics"`       // Prometheus /metrics
	DailyCSV             bool                    `json:"dailyCsv"`
	HistoryStats         []string                `json:"historyStats,omitempty"`
}

// Retention is how long data is kept.
type Retention struct {
	MinuteDays int `json:"minuteDays"`
	HourDays   int `json:"hourDays"`
	EventDays  int `json:"eventDays"`
	DNSDays    int `json:"dnsDays"`
}

// PrivacyCfg controls what reports reveal.
type PrivacyCfg struct {
	HideIPs      bool `json:"hideIps"`
	HideNetNames bool `json:"hideNetworkNames"`
}

// DashboardCfg secures the dashboard.
type DashboardCfg struct {
	RequirePassword bool   `json:"requirePassword"`
	PasswordHash    string `json:"passwordHash,omitempty"`
	AllowLAN        bool   `json:"allowLan"` // listen on all interfaces (requires password)
}

// RecommendedHistoryStats is what the History page shows by default.
var RecommendedHistoryStats = []string{"latency", "loss", "jitter", "band"}

func defaultConfig() *Config {
	c := &Config{
		Version:       2,
		DashboardPort: 8642,
		Preset:        "balanced",
		AutoBoost:     true,
		Retention:     Retention{MinuteDays: 30, HourDays: 400, EventDays: 400, DNSDays: 14},
		Notify: NotifyCfg{
			Enabled: true, OnRecovery: true,
			Categories: map[string]bool{"outage": true, "local": true, "isp": true, "regions": true, "apps": true, "games": false,
				"changes": true, "devices": true, "firewall": true, "speed": false, "summary": true, "usage": true},
			QuietStart: "23:30", QuietEnd: "07:30", CooldownMin: 10,
		},
		Thresholds: Thresholds{
			WindowSec: 60, LossWarn: 1, LossBad: 5, JitterWarn: 20, JitterBad: 50,
			LatFactorWarn: 1.5, LatAddWarnMs: 20, LatFactorBad: 2.5, LatAddBadMs: 60,
			PersistSec: 20, ClearSec: 60,
		},
		Speed:       SpeedCfg{Mode: "standard", IntervalHours: 12, SkipOnMetered: true},
		Apps:        map[string]bool{},
		Networks:    map[string]NetworkPrefs{},
		Firewall:    FirewallCfg{Mode: "watch"},
		UpdateCheck: true, OutsideChecks: true,
		DNSBlock: DNSBlockCfg{Lists: append([]string{}, defaultBlockLists...), Allow: []string{}, Block: []string{}, Custom: []CustomList{}},
	}
	c.Groups, c.Targets = catalogue()
	applyPreset(c, "balanced")
	return c
}

// validate fixes up invalid values so the engine never sees nonsense.
func (c *Config) validate() error {
	if c.DashboardPort < 1024 || c.DashboardPort > 65535 {
		return fmt.Errorf("dashboard port must be 1024–65535")
	}
	clampI := func(v *int, lo, hi int) {
		if *v < lo {
			*v = lo
		}
		if *v > hi {
			*v = hi
		}
	}
	r := &c.Retention
	clampI(&r.MinuteDays, 1, 365)
	clampI(&r.HourDays, 7, 3650)
	clampI(&r.EventDays, 7, 3650)
	clampI(&r.DNSDays, 1, 365)
	th := &c.Thresholds
	clampI(&th.WindowSec, 10, 600)
	clampI(&th.PersistSec, 0, 3600)
	clampI(&th.ClearSec, 5, 3600)
	clampF(&th.LatFactorWarn, 1, 20)
	clampF(&th.LatFactorBad, 1, 50)
	clampI(&c.Notify.CooldownMin, 0, 1440)
	ch := &c.Checks
	for _, p := range []*PeriodicCheck{&ch.PublicIP, &ch.NAT, &ch.MTU, &ch.IPv6, &ch.DNSHijack, &ch.Captive, &ch.DoH, &ch.Apps, &ch.StatusPages} {
		clampI(&p.IntervalMin, 1, 1440)
	}
	clampI(&ch.Traceroute.IntervalMin, 5, 1440)
	clampI(&ch.MTRIntervalSec, 2, 600)
	s := &c.Speed
	clampI(&s.IntervalHours, 1, 168)
	clampI(&s.Streams, 0, 16)
	clampI(&s.PhaseSec, 0, 30)
	if s.Mode != "quick" && s.Mode != "full" {
		s.Mode = "standard"
	}
	clampF(&s.PlanDownMbps, 0, 100000)
	clampF(&s.PlanUpMbps, 0, 100000)
	switch c.Firewall.Mode {
	case "watch", "ask", "strict":
	default:
		c.Firewall.Mode = "watch"
	}
	if c.Dashboard.AllowLAN && (!c.Dashboard.RequirePassword || c.Dashboard.PasswordHash == "") {
		return fmt.Errorf("opening the dashboard to other devices needs a dashboard password")
	}
	gids := map[string]bool{}
	for i := range c.Groups {
		g := &c.Groups[i]
		if g.ID == "" {
			return fmt.Errorf("group without id")
		}
		gids[g.ID] = true
		min := 0.5
		if g.Role == "web" || g.Role == "service" {
			min = 10
		}
		clampF(&g.IntervalSec, min, 3600)
	}
	ids := map[string]bool{}
	out := c.Targets[:0]
	for _, t := range c.Targets {
		if t.Auto && !t.Pinned {
			continue
		}
		t.Auto = false
		t.Host = strings.TrimSpace(t.Host)
		t.Name = strings.TrimSpace(t.Name)
		if t.ID == "" || ids[t.ID] {
			return fmt.Errorf("duplicate or empty target id %q", t.ID)
		}
		if !gids[t.Group] {
			return fmt.Errorf("target %q has unknown group %q", t.Name, t.Group)
		}
		switch t.Method {
		case "icmp", "dns":
		case "tcp", "udp":
			if t.Port <= 0 || t.Port > 65535 {
				return fmt.Errorf("target %q needs a port", t.Name)
			}
		case "http":
			if !strings.HasPrefix(t.Host, "http://") && !strings.HasPrefix(t.Host, "https://") {
				return fmt.Errorf("target %q: URL must start with http:// or https://", t.Name)
			}
		default:
			return fmt.Errorf("target %q has unknown method %q", t.Name, t.Method)
		}
		if t.Host == "" {
			return fmt.Errorf("target %q has no host", t.Name)
		}
		if t.Name == "" {
			t.Name = t.Host
		}
		ids[t.ID] = true
		out = append(out, t)
	}
	c.Targets = out
	if c.Networks == nil {
		c.Networks = map[string]NetworkPrefs{}
	}
	for k, n := range c.Networks {
		if n.Plan.DownMbps == 0 && n.SpeedPlan > 0 {
			n.Plan.DownMbps = n.SpeedPlan // from older versions
		}
		n.SpeedPlan = 0
		n.Plan.clean()
		c.Networks[k] = n
	}
	if c.Apps == nil {
		c.Apps = map[string]bool{}
	}
	if c.Notify.Categories == nil {
		c.Notify.Categories = defaultConfig().Notify.Categories
	}
	seen := map[string]bool{}
	for i := range c.Notify.Channels {
		chn := &c.Notify.Channels[i]
		if chn.ID == "" || seen[chn.ID] {
			chn.ID = fmt.Sprintf("ch%d", i+1)
		}
		seen[chn.ID] = true
		if chn.Enabled {
			// secrets are stored encrypted: check the real values, not the ciphertext
			if err := decryptChannels([]alert.Channel{*chn})[0].Validate(); err != nil {
				return fmt.Errorf("alert channel %q: %v", chn.Name, err)
			}
		}
	}
	return nil
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	c := defaultConfig()
	c.Groups, c.Targets, c.Notify.Channels = nil, nil, nil
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("settings file is not valid JSON: %w", err)
	}
	mergeCatalogue(c)
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// mergeCatalogue adds groups/targets that are new in this version while keeping
// the user's own choices for existing ones.
func mergeCatalogue(c *Config) {
	groups, targets := catalogue()
	repairRetired(c, targets)
	have := map[string]bool{}
	for _, g := range c.Groups {
		have[g.ID] = true
	}
	for _, g := range groups {
		if !have[g.ID] {
			c.Groups = append(c.Groups, g)
		}
	}
	haveT := map[string]bool{}
	for _, t := range c.Targets {
		haveT[t.ID] = true
	}
	known := c.hiddenSet()
	for _, t := range targets {
		if !haveT[t.ID] && !known[t.ID] {
			t.Enabled = t.Tier > 0 && t.Tier <= presetTier(c.Preset)
			c.Targets = append(c.Targets, t)
		}
	}
}

// hiddenSet lists targets the user removed on purpose (auto-discovered or from the
// catalogue), so discovery and upgrades don't bring them back.
func (c *Config) hiddenSet() map[string]bool {
	m := map[string]bool{}
	for _, id := range c.HiddenAuto {
		m[id] = true
	}
	return m
}

func saveConfig(path string, c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (c *Config) clone() *Config {
	b, _ := json.Marshal(c)
	n := &Config{}
	_ = json.Unmarshal(b, n)
	return n
}

func (c *Config) group(id string) *Group {
	for i := range c.Groups {
		if c.Groups[i].ID == id {
			return &c.Groups[i]
		}
	}
	return nil
}

func (c *Config) netPrefs(key string) NetworkPrefs {
	if p, ok := c.Networks[key]; ok {
		return p
	}
	return NetworkPrefs{Kind: "home"}
}

// baseDir is where settings and data live: next to the exe when it is a portable
// copy (a writable folder that already has networkwarden.json or a "portable" file),
// otherwise %LOCALAPPDATA%\NetworkWarden.
func baseDir() string {
	exe, err := os.Executable()
	if err == nil {
		d := filepath.Dir(exe)
		for _, marker := range []string{"networkwarden.json", "portable.txt"} {
			if _, err := os.Stat(filepath.Join(d, marker)); err == nil && writable(d) {
				return d
			}
		}
	}
	d := filepath.Join(os.Getenv("LOCALAPPDATA"), "NetworkWarden")
	os.MkdirAll(d, 0o755)
	return d
}

func writable(d string) bool {
	test := filepath.Join(d, ".nw-write-test")
	f, err := os.Create(test)
	if err != nil {
		return false
	}
	f.Close()
	os.Remove(test)
	return true
}
