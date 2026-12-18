package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luvariox/network-warden/internal/alert"
	"github.com/luvariox/network-warden/internal/geo"
	"github.com/luvariox/network-warden/internal/probe"
	"github.com/luvariox/network-warden/internal/speed"
	"github.com/luvariox/network-warden/internal/store"
)

func TestDefaultConfigValid(t *testing.T) {
	c := defaultConfig()
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	if c.Preset != "balanced" {
		t.Fatal(c.Preset)
	}
	for _, tg := range c.Targets {
		if strings.Contains(strings.ToLower(tg.Host), "amberit") || strings.Contains(strings.ToLower(tg.Host), "dotinternet") {
			t.Fatalf("country-specific target left in catalogue: %s", tg.Host)
		}
	}
	ids := map[string]bool{}
	for _, tg := range c.Targets {
		if ids[tg.ID] {
			t.Fatalf("duplicate id %s", tg.ID)
		}
		ids[tg.ID] = true
	}
}

func TestPresetsScaleData(t *testing.T) {
	prev := 0.0
	for _, p := range Presets {
		c := defaultConfig()
		if err := applyPreset(c, p.ID); err != nil {
			t.Fatal(err)
		}
		if err := c.validate(); err != nil {
			t.Fatalf("%s: %v", p.ID, err)
		}
		mb := EstimateMBPerHour(c, map[string]int{"lan": 1, "isp": 3, "domestic": 6})
		t.Logf("%-9s %5.1f MB/h", p.ID, mb)
		if mb <= prev {
			t.Fatalf("preset %s (%.1f MB/h) should use more than the previous (%.1f)", p.ID, mb, prev)
		}
		prev = mb
	}
	// Balanced must stay modest
	c := defaultConfig()
	if mb := EstimateMBPerHour(c, map[string]int{"lan": 1, "isp": 3, "domestic": 6}); mb > 12 {
		t.Fatalf("balanced uses %.1f MB/h", mb)
	}
}

func TestUserTargetsSurvivePresetChange(t *testing.T) {
	c := defaultConfig()
	c.Targets = append(c.Targets, Target{ID: "mine", Name: "My server", Group: "services", Method: "tcp", Host: "example.com", Port: 443, Enabled: true})
	applyPreset(c, "minimum")
	for _, tg := range c.Targets {
		if tg.ID == "mine" && !tg.Enabled {
			t.Fatal("preset must not disable user targets")
		}
	}
}

func TestConfigRejectsLANWithoutPassword(t *testing.T) {
	c := defaultConfig()
	c.Dashboard.AllowLAN = true
	if c.validate() == nil {
		t.Fatal("LAN access without password must be refused")
	}
}

func TestMigrateV1Config(t *testing.T) {
	dir := t.TempDir()
	v1 := `{"dashboardPort":9000,"startWithWindows":true,"retentionDays":45,
	"notify":{"enabled":true,"onRecovery":false,"onOutage":true,"onLocal":true,"onIsp":true,"onRegions":false,"onServices":true,"onChanges":true,"quietHours":true,"quietStart":"22:00","quietEnd":"06:00","cooldownMin":5},
	"thresholds":{"windowSec":90,"lossWarn":2,"lossBad":6,"jitterWarn":25,"jitterBad":60,"latFactorWarn":1.5,"latAddWarnMs":20,"latFactorBad":2.5,"latAddBadMs":60,"persistSec":30,"clearSec":60},
	"targets":[{"id":"jp-aws","name":"AWS Tokyo","group":"asia","method":"tcp","host":"dynamodb.ap-northeast-1.amazonaws.com","port":443,"enabled":true},{"id":"bd-amber","name":"Amber","group":"isp","method":"icmp","host":"speedtest.amberit.com.bd","enabled":true},
	{"id":"custom1","name":"Office VPN","group":"vpn-group","method":"tcp","host":"vpn.example.com","port":443,"enabled":true}]}`
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(v1), 0o644)
	c, ok := migrateV1Config(filepath.Join(dir, "config.json"), defaultConfig())
	if !ok {
		t.Fatal("migration failed")
	}
	if c.DashboardPort != 9000 || !c.StartWithWindows || c.Retention.MinuteDays != 45 || c.Notify.OnRecovery || !c.Notify.QuietHours || c.Thresholds.WindowSec != 90 {
		t.Fatalf("settings not carried over: %+v", c)
	}
	if c.Notify.Categories["regions"] || !c.Notify.Categories["apps"] {
		t.Fatal("categories")
	}
	var found, amber bool
	for _, tg := range c.Targets {
		if tg.ID == "custom1" {
			found = tg.Group == "services"
		}
		if tg.ID == "bd-amber" || tg.ID == "jp-aws" {
			amber = true
		}
	}
	if !found || amber {
		t.Fatalf("custom target kept=%v, amber dropped=%v", found, !amber)
	}
}

func TestStatusFor(t *testing.T) {
	th := defaultConfig().Thresholds
	if s := StatusFor(Stats{N: 10, Lost: 10}, 0, "icmp", th); s != "down" {
		t.Fatal(s)
	}
	if s := StatusFor(Stats{N: 60, Lost: 4, Loss: 6.7, Avg: 20}, 20, "icmp", th); s != "bad" {
		t.Fatal(s)
	}
	// slow checks: one miss out of 3 is "degraded", two misses are "bad"
	if s := StatusFor(Stats{N: 3, Lost: 1, Loss: 33.3, Avg: 100}, 130, "http", th); s != "warn" {
		t.Fatal("single miss on a slow check:", s)
	}
	if s := StatusFor(Stats{N: 3, Lost: 2, Loss: 66.7, Avg: 100}, 130, "http", th); s != "bad" {
		t.Fatal("two misses:", s)
	}
	if s := StatusFor(Stats{N: 60, Lost: 1, Loss: 1.7, Avg: 20}, 20, "icmp", th); s != "warn" {
		t.Fatal("one miss in 60 with loss over the warn line:", s)
	}
	if s := StatusFor(Stats{N: 60, Avg: 60}, 20, "icmp", th); s != "warn" { // 60 > 20*1.5+20
		t.Fatal(s)
	}
	if s := StatusFor(Stats{N: 60, Avg: 21}, 20, "icmp", th); s != "ok" {
		t.Fatal(s)
	}
}

func TestBaselineFallsFastRisesSlow(t *testing.T) {
	b := UpdateBaseline(0, store.MinuteAgg{N: 60, P50: 50})
	if b != 50 {
		t.Fatal(b)
	}
	b2 := UpdateBaseline(b, store.MinuteAgg{N: 60, P50: 150})
	if b2 > 52 {
		t.Fatalf("rose too fast: %v", b2)
	}
	b3 := UpdateBaseline(b, store.MinuteAgg{N: 60, P50: 20})
	if b3 > 45 {
		t.Fatalf("fell too slowly: %v", b3)
	}
	if UpdateBaseline(b, store.MinuteAgg{N: 60, Lost: 10, P50: 500}) != b {
		t.Fatal("lossy minute must not move the baseline")
	}
}

func TestMinuteOf(t *testing.T) {
	a := MinuteOf(60, []float32{10, 20, 30, 40}, 1)
	if a.N != 5 || a.Lost != 1 || a.Avg != 25 || a.Min != 10 || a.Max != 40 || a.Jit != 10 {
		t.Fatalf("%+v", a)
	}
}

func TestLayerLevel(t *testing.T) {
	cases := []struct {
		n, down, bad, warn int
		want               string
	}{{3, 3, 0, 0, "down"}, {4, 1, 0, 0, "ok"}, {4, 1, 1, 0, "bad"}, {4, 0, 0, 2, "warn"}, {0, 0, 0, 0, "unknown"}}
	for _, c := range cases {
		if got := LayerLevel(c.n, c.down, c.bad, c.warn); got != c.want {
			t.Errorf("%+v -> %s", c, got)
		}
	}
}

func TestNetworkIdentity(t *testing.T) {
	if k := NetworkKey("24342", "AA:BB:CC:DD:EE:FF"); k != "AS24342/aabbccddeeff" {
		t.Fatal(k)
	}
	if n := NetworkDisplayName("AmberIT Limited", "HomeWiFi", "AA:BB", "", false); n != "AmberIT Limited · HomeWiFi" {
		t.Fatal(n)
	}
	// Ethernet, unknown router brand, only network with this ISP: just the ISP (as in v1)
	if n := NetworkDisplayName("AmberIT Limited", "", "AA:BB:CC:DD:EE:FF", "", false); n != "AmberIT Limited" {
		t.Fatal(n)
	}
	// another network with the same ISP: the router tells them apart
	if n := NetworkDisplayName("AmberIT Limited", "", "AA:BB:CC:DD:EE:FF", "", true); n != "AmberIT Limited · router EEFF" {
		t.Fatal(n)
	}
	if n := NetworkDisplayName("AmberIT Limited", "", "AA:BB:CC:DD:EE:FF", "TP-Link Archer C6", false); n != "AmberIT Limited · TP-Link Archer C6" {
		t.Fatal(n)
	}
	// same ISP, different router = different network (office vs home)
	if NetworkKey("24342", "11:11:11:11:11:11") == NetworkKey("24342", "22:22:22:22:22:22") {
		t.Fatal("office and home must differ")
	}
}

func TestAppVerdict(t *testing.T) {
	checks := []probe.AppCheck{{ID: "a", Name: "Messages", Critical: true}, {ID: "b", Name: "Voice", Critical: true}}
	res := []probe.AppResult{{CheckID: "a", Name: "Messages", Status: "ok"}, {CheckID: "b", Name: "Voice", Status: "fail", Detail: "no UDP replies"}}
	st, head, detail := AppVerdict("Discord", checks, res, nil)
	if st != "fail" || !strings.Contains(head, "voice not working") || !strings.Contains(detail, "partial") {
		t.Fatal(st, head, detail)
	}
	sp := &probe.StatusPage{Indicator: "major", Description: "Major outage", Incident: "Voice down"}
	if st, _, _ := AppVerdict("Discord", checks, res, sp); st != "outage" {
		t.Fatal("status page outage should be blamed on the service")
	}
	res[1].Status = "blocked"
	if st, _, _ := AppVerdict("Discord", checks, res, nil); st != "blocked" {
		t.Fatal(st)
	}
}

func TestVersionCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{{"2.0.1", "2.0.0", true}, {"2.0.0", "2.0.0-beta.3", true}, {"2.0.0-beta.10", "2.0.0-beta.9", true}, {"2.0.0-beta.1", "2.0.0", false}, {"1.9.9", "2.0.0-beta.1", false}}
	for _, c := range cases {
		if got := NewerVersion(c.a, c.b); got != c.want {
			t.Errorf("%s > %s = %v", c.a, c.b, got)
		}
	}
}

func TestReportCard(t *testing.T) {
	if g := ReportCard(Summary{UptimePct: 99.99}); g != "A" {
		t.Fatal(g)
	}
	if g := ReportCard(Summary{UptimePct: 96, PlanPct: 40}); g != "F" {
		t.Fatal(g)
	}
}

func TestQuietHours(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 1, 1, h, m, 0, 0, time.Local) }
	if !inQuietHours("23:30", "07:30", at(2, 0)) || inQuietHours("23:30", "07:30", at(12, 0)) || !inQuietHours("01:00", "05:00", at(3, 0)) {
		t.Fatal("quiet hours")
	}
}

func TestRedact(t *testing.T) {
	s := redact("router 192.168.1.1 then 103.4.145.1 and 1.1.1.1", true)
	if strings.Contains(s, "192.168") || strings.Contains(s, "103.4") || !strings.Contains(s, "1.1.1.1") {
		t.Fatal(s)
	}
}

func TestSecretsRoundTrip(t *testing.T) {
	p := protect("bot-token-123")
	if !strings.HasPrefix(p, dpapiPrefix) || strings.Contains(p, "bot-token") {
		t.Fatal(p)
	}
	if unprotect(p) != "bot-token-123" {
		t.Fatal("round trip")
	}
}

func TestPasswordHash(t *testing.T) {
	h := hashPassword("correct horse")
	if !checkPassword(h, "correct horse") || checkPassword(h, "wrong") {
		t.Fatal("password check")
	}
}

// newTestEngine builds an engine on a temp store without starting probes.
func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := defaultConfig()
	return NewEngine(cfg, filepath.Join(dir, "networkwarden.json"), dir, st)
}

func TestServerGuards(t *testing.T) {
	e := newTestEngine(t)
	h := e.Handler(8642)
	do := func(method, host, path string, hdr bool, body string) int {
		r := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
		r.RemoteAddr = simBrowser
		r.Host = host
		if hdr {
			r.Header.Set(csrfHeader, "1")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := do("GET", "127.0.0.1:8642", "/api/state", false, ""); c != 200 {
		t.Fatalf("state %d", c)
	}
	if c := do("GET", "evil.example:8642", "/api/state", false, ""); c != 403 {
		t.Fatalf("DNS rebinding must be blocked: %d", c)
	}
	if c := do("POST", "127.0.0.1:8642", "/api/pause", false, `{"paused":true}`); c != 403 {
		t.Fatalf("cross-site POST must be blocked: %d", c)
	}
	if c := do("POST", "127.0.0.1:8642", "/api/pause", true, `{"paused":true}`); c != 200 {
		t.Fatalf("pause %d", c)
	}
	if !e.Paused() {
		t.Fatal("not paused")
	}
}

func TestServerConfigMasksSecrets(t *testing.T) {
	e := newTestEngine(t)
	h := e.Handler(8642)
	c := e.Config()
	c.Notify.Channels = append(c.Notify.Channels, alertChannel("telegram", "123:ABC", "42"))
	body, _ := json.Marshal(c)
	r := httptest.NewRequest("POST", "http://127.0.0.1:8642/api/config", bytes.NewReader(body))
	r.RemoteAddr = simBrowser
	r.Host = "127.0.0.1:8642"
	r.Header.Set(csrfHeader, "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "123:ABC") {
		t.Fatal("secret leaked to the dashboard")
	}
	saved, _ := os.ReadFile(e.cfgPath)
	if strings.Contains(string(saved), "123:ABC") {
		t.Fatal("secret stored in plain text")
	}
	if got := decryptChannels(e.Config().Notify.Channels)[0].BotToken; got != "123:ABC" {
		t.Fatal("secret lost", got)
	}
	// saving again with the mask keeps the secret
	var back Config
	json.Unmarshal(w.Body.Bytes(), &back)
	body, _ = json.Marshal(back)
	r = httptest.NewRequest("POST", "http://127.0.0.1:8642/api/config", bytes.NewReader(body))
	r.RemoteAddr = simBrowser
	r.Host = "127.0.0.1:8642"
	r.Header.Set(csrfHeader, "1")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got := decryptChannels(e.Config().Notify.Channels)[0].BotToken; got != "123:ABC" {
		t.Fatal("mask overwrote the secret", got)
	}
}

func TestReportRenders(t *testing.T) {
	e := newTestEngine(t)
	e.addEvent(store.Event{Level: "bad", Kind: "outage", Layer: "isp", Title: "Internet outage", Detail: "router 192.168.1.1 fine"})
	e.addEvent(store.Event{Level: "ok", Kind: "outage-end", Title: "Internet is back", DurMs: 120000})
	var buf bytes.Buffer
	o := ReportOptions{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Minute), Privacy: true}
	if err := e.WriteReport(&buf, o); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	if !strings.Contains(s, "Internet outage") || strings.Contains(s, "192.168.1.1") || !strings.Contains(s, "1 outages") {
		t.Fatal(s[:min(2000, len(s))])
	}
	var zipBuf bytes.Buffer
	if err := e.WriteEvidence(&zipBuf, o); err != nil || zipBuf.Len() < 500 {
		t.Fatal(err, zipBuf.Len())
	}
	_ = http.StatusOK
}

func alertChannel(kind, token, chat string) alert.Channel {
	return alert.Channel{ID: "c1", Kind: kind, Name: "Phone", Enabled: true, BotToken: token, ChatID: chat}
}

// Webhook addresses are encrypted before the config is checked; the check must
// still see the real address (Discord and webhook channels used to be refused).
func TestWebhookChannelsSave(t *testing.T) {
	for _, ch := range []alert.Channel{
		{ID: "d1", Kind: "discord", Name: "Discord", Enabled: true, URL: "https://discord.com/api/webhooks/123/abc"},
		{ID: "w1", Kind: "webhook", Name: "Hook", Enabled: true, URL: "https://example.com/hook?key=s3cret"},
	} {
		e := newTestEngine(t)
		h := e.Handler(8642)
		save := func(c *Config) *httptest.ResponseRecorder {
			body, _ := json.Marshal(c)
			r := httptest.NewRequest("POST", "http://127.0.0.1:8642/api/config", bytes.NewReader(body))
			r.RemoteAddr, r.Host = simBrowser, "127.0.0.1:8642"
			r.Header.Set(csrfHeader, "1")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w
		}
		c := e.Config()
		c.Notify.Channels = append(c.Notify.Channels, ch)
		w := save(c)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", ch.Kind, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), ch.URL) {
			t.Fatalf("%s: address shown to the dashboard", ch.Kind)
		}
		if saved, _ := os.ReadFile(e.cfgPath); strings.Contains(string(saved), ch.URL) {
			t.Fatalf("%s: address stored in plain text", ch.Kind)
		}
		// saving again (the dashboard sends the mask back) keeps the address
		var back Config
		json.Unmarshal(w.Body.Bytes(), &back)
		if w := save(&back); w.Code != 200 {
			t.Fatalf("%s resave: %d %s", ch.Kind, w.Code, w.Body.String())
		}
		if got := decryptChannels(e.Config().Notify.Channels)[0].URL; got != ch.URL {
			t.Fatalf("%s: address lost: %q", ch.Kind, got)
		}
		// and a config file with the encrypted address loads again
		if _, err := loadConfig(e.cfgPath); err != nil {
			t.Fatalf("%s: reload: %v", ch.Kind, err)
		}
	}
	// a wrong Discord address is still refused with the friendly message
	e := newTestEngine(t)
	c := e.Config()
	c.Notify.Channels = []alert.Channel{{ID: "d1", Kind: "discord", Name: "D", Enabled: true, URL: protect("https://example.com/x")}}
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "Discord webhook URL") {
		t.Fatal(err)
	}
}

// The report must identify the line for the ISP, and leave addresses out in privacy mode.
func TestReportShowsConnection(t *testing.T) {
	e := newTestEngine(t)
	e.mu.Lock()
	e.net.Key, e.net.Name, e.net.ISP, e.net.ASN, e.net.ASName = "AS64500/aa", "Home", "ExampleNet", "64500", "EXAMPLENET-AS"
	e.net.PublicIP, e.net.ISPHop = "203.0.113.7", "198.51.100.1"
	e.adapter.Kind, e.adapter.Gateway, e.adapter.DNS = "Ethernet", "192.168.1.1", []string{"192.168.1.1"}
	e.adapter.IPv6Global = []string{"2001:db8::7"}
	e.mu.Unlock()
	e.addEvent(store.Event{Level: "info", Kind: "change", Layer: "isp", Title: "Public IP changed", Detail: "203.0.113.6 → 203.0.113.7 (router reconnected or ISP reassigned)"})
	render := func(privacy bool) string {
		var buf bytes.Buffer
		o := ReportOptions{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Minute), Privacy: privacy, ProblemsOnly: true}
		if err := e.WriteReport(&buf, o); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	out := render(false)
	for _, want := range []string{"Your connection", "ExampleNet (AS64500 EXAMPLENET-AS)", "203.0.113.7", "2001:db8::7", "198.51.100.1", "Ethernet", "203.0.113.6 → 203.0.113.7"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	out = render(true)
	for _, leak := range []string{"203.0.113.7", "203.0.113.6", "2001:db8::7", "198.51.100.1", "192.168.1.1"} {
		if strings.Contains(out, leak) {
			t.Errorf("privacy report shows %q", leak)
		}
	}
	if !strings.Contains(out, "ExampleNet (AS64500") || !strings.Contains(out, "Privacy mode is on") {
		t.Error("privacy report should still name the ISP and explain what's hidden")
	}
}

// Feedback info must describe the app without anything that identifies the user.
func TestFeedbackInfoHasNoPersonalData(t *testing.T) {
	e := newTestEngine(t)
	e.mu.Lock()
	e.net.Key, e.net.Name, e.net.PublicIP, e.net.SSID, e.net.ISP = "AS64500/aa", "Home Wi-Fi", "203.0.113.7", "MyWiFi", "ExampleNet"
	e.adapter.Kind, e.adapter.Gateway = "Wi-Fi", "192.168.1.1"
	e.mu.Unlock()
	info := e.feedbackInfo()
	for _, want := range []string{"Network Warden " + appVersion, "build", "Connection: Wi-Fi", "Firewall helper:"} {
		if !strings.Contains(info, want) {
			t.Errorf("info lacks %q:\n%s", want, info)
		}
	}
	for _, leak := range []string{"203.0.113.7", "192.168.1.1", "MyWiFi", "Home Wi-Fi", "ExampleNet"} {
		if strings.Contains(info, leak) {
			t.Errorf("info leaks %q", leak)
		}
	}
}

func TestChangelog(t *testing.T) {
	vs := parseChangelog(changelogMD)
	if len(vs) < 2 {
		t.Fatalf("parsed %d versions", len(vs))
	}
	found := false
	for _, v := range vs {
		if v.Version == appVersion {
			found = true
		}
		n := 0
		for _, g := range v.Groups {
			n += len(g.Items)
			if g.Title == "" {
				t.Errorf("%s: group without a title", v.Version)
			}
		}
		if n == 0 || v.Date == "" {
			t.Errorf("%s: no items or no date", v.Version)
		}
	}
	if !found {
		t.Errorf("CHANGELOG.md has no section for the current version %s", appVersion)
	}
	// wrapped items and the markdown subset
	got := parseChangelog("intro\n## 1.2 — today\n### Fixed\n- one\n  continued\n- two\n## 1.1 — x\n- loose\n")
	if len(got) != 2 || got[0].Groups[0].Items[0] != "one continued" || got[0].Groups[0].Items[1] != "two" || got[1].Groups[0].Title != "Changes" {
		t.Fatalf("%+v", got)
	}
}

func TestWhatsNewOnlyAfterAnUpdate(t *testing.T) {
	e := newTestEngine(t)
	if v := e.whatsNew(); v != "" {
		t.Fatal("fresh install should show nothing, got", v)
	}
	if v := e.whatsNew(); v != "" {
		t.Fatal("same version again should show nothing, got", v)
	}
	e.store.SetMeta("seen_version", "1.0.0") // as if updated from an older version
	if v := e.whatsNew(); v != appVersion {
		t.Fatal("after an update expected", appVersion, "got", v)
	}
	do := func() int {
		r := httptest.NewRequest("POST", "http://127.0.0.1:8642/api/whatsnew/seen", strings.NewReader("{}"))
		r.RemoteAddr, r.Host = simBrowser, "127.0.0.1:8642"
		r.Header.Set(csrfHeader, "1")
		w := httptest.NewRecorder()
		e.Handler(8642).ServeHTTP(w, r)
		return w.Code
	}
	if c := do(); c != 200 {
		t.Fatal(c)
	}
	if v := e.whatsNew(); v != "" {
		t.Fatal("dismissed banner came back:", v)
	}
}

func TestOneCopyPerDataFolder(t *testing.T) {
	a, b := instanceName(`C:\Users\x\AppData\Local\NetworkWarden\data`), instanceName(`c:\users\X\appdata\local\networkwarden\data\`)
	if a != b {
		t.Fatal("same folder, different spelling, must be the same copy:", a, b)
	}
	if a == instanceName(`D:\Portable\data`) {
		t.Fatal("different folders must not block each other")
	}
	name := instanceName(t.TempDir())
	if !claimMutex(name) {
		t.Fatal("first claim failed")
	}
	if claimMutex(name) {
		t.Fatal("second copy of the same folder was allowed")
	}
}

func TestRetiredServersAreRepaired(t *testing.T) {
	c := defaultConfig()
	c.Targets = []Target{
		{ID: "do-sgp1", Name: "DigitalOcean Singapore", Group: "cloud", Method: "tcp", Host: "speedtest-sgp1.digitalocean.com", Port: 443, Enabled: true},
		{ID: "jp-osaka", Name: "Osaka (Vultr)", Group: "asia", Method: "icmp", Host: "itm-jp-ping.vultr.com", Enabled: true},
		{ID: "do-fra1", Name: "My edited one", Group: "cloud", Method: "tcp", Host: "my.server.example", Port: 443, Enabled: true},
	}
	mergeCatalogue(c)
	byID := map[string]Target{}
	for _, tg := range c.Targets {
		byID[tg.ID] = tg
	}
	if h := byID["do-sgp1"].Host; h != "sgp1.digitaloceanspaces.com" || !byID["do-sgp1"].Enabled {
		t.Fatal("not updated:", h)
	}
	if _, ok := byID["jp-osaka"]; ok {
		t.Fatal("removed server kept")
	}
	if byID["do-fra1"].Host != "my.server.example" {
		t.Fatal("user's edited server was overwritten")
	}
	_, cat := catalogue()
	for _, tg := range cat {
		if old, ok := retiredHosts[tg.ID]; ok && strings.EqualFold(old, tg.Host) {
			t.Fatal("catalogue still uses a retired address:", tg.ID)
		}
	}
}

func TestSpeedRoutes(t *testing.T) {
	list := []speed.Server{{Name: "My ISP", Host: "a", Domestic: true}, {Name: "Other ISP", Host: "b", Domestic: true}, {Name: "Unknown", Host: "c", Domestic: true}}
	asn := map[string]geo.ASNInfo{"a": {ASN: "100"}, "b": {ASN: "200", Name: "OTHER-AS - Other Net Ltd, BD"}}
	lookup := func(h string) geo.ASNInfo { return asn[h] }
	classifyRoutes(list, "100", lookup)
	if list[0].Route != "isp" || list[1].Route != "exchange" || list[2].Route != "" {
		t.Fatalf("%+v", list)
	}
	if !strings.Contains(list[1].Note, "Other Net") {
		t.Error(list[1].Note)
	}
	if n := cacheNote("a", "100", lookup); !strings.Contains(n, "inside your ISP") {
		t.Error(n)
	}
	if n := cacheNote("b", "100", lookup); !strings.Contains(n, "no cache inside your ISP") {
		t.Error(n)
	}
	// a full test runs each route once; standard prefers the ISP's own server
	o := speed.Options{Mode: speed.Full, Domestic: list, International: []speed.Server{{Name: "SG", Provider: "ookla"}}, Cache: &speed.GoogleCache}
	routes := map[string]int{}
	for _, ph := range o.Plan() {
		if ph.Direction == "down" && ph.Route != "" {
			routes[ph.Route]++
		}
	}
	for _, r := range speed.Routes {
		if routes[r] != 1 {
			t.Errorf("route %s planned %d times", r, routes[r])
		}
	}
	o.Mode = speed.Standard
	var dom []string
	for _, ph := range o.Plan() {
		if ph.Domestic {
			dom = append(dom, ph.Server)
		}
	}
	if len(dom) != 1 || dom[0] != "My ISP" {
		t.Error("standard test domestic:", dom)
	}
}

func TestPlanVsReality(t *testing.T) {
	// nothing entered: measured values only, no pass/fail, no complaint
	pc := buildPlanCheck(ISPPlan{}, planMeasure{tests: 3, down: 60, up: 55, lowest: 40, uptime: 99.9})
	if pc.Known || pc.Message != "" {
		t.Fatal("blank plan should judge nothing")
	}
	for _, r := range pc.Rows {
		if r.Verdict != "" {
			t.Errorf("%s judged without a promise: %s", r.What, r.Verdict)
		}
	}
	// the user's kind of plan: 80 Mbps, 1:8 sharing, public IPv4 promised but behind CGNAT
	p := ISPPlan{ISP: "ExampleNet", Name: "Gold", CustomerID: "C-123", DownMbps: 80, Contention: 8, UptimePct: 99.5, IPv4: "public", IPv6: "static"}
	m := planMeasure{tests: 4, down: 50, up: 70, lowest: 8, belowFloor: 1, uptime: 99.1, ipv4Shared: "yes", ipv6Changes: 2,
		routes: map[string][]float64{"isp": {75}, "intl": {30}}, routeNote: map[string]string{"isp": "hosted by your ISP"}, restLat: 20, eveningLat: 45}
	pc = buildPlanCheck(p, m)
	got := map[string]string{}
	for _, r := range pc.Rows {
		got[r.What] = r.Verdict
	}
	want := map[string]string{"Download speed (median)": "short", "Guaranteed minimum (1:8 sharing)": "fail", "Uptime": "short",
		"Public IPv4 address": "short", "IPv6 prefix": "short", "Inside your ISP": "", "International": ""}
	for k, v := range want {
		if gv, ok := got[k]; !ok || gv != v {
			t.Errorf("%s: got %q (present %v) want %q", k, gv, ok, v)
		}
	}
	for _, s := range []string{"customer ID C-123", "Gold", "promised 80 Mbps, measured 50 Mbps", "Evenings", "4 speed tests"} {
		if !strings.Contains(pc.Message+pc.Subject, s) {
			t.Errorf("complaint lacks %q:\n%s", s, pc.Message)
		}
	}
	if compareSpeed(80, 70, 10) != "met" || compareSpeed(80, 9, 10) != "fail" || compareSpeed(0, 50, 0) != "" {
		t.Error("compareSpeed")
	}
	// old single "plan speed" setting moves into the plan
	c := defaultConfig()
	c.Networks["k"] = NetworkPrefs{Kind: "home", SpeedPlan: 100}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	if n := c.Networks["k"]; n.Plan.DownMbps != 100 || n.SpeedPlan != 0 {
		t.Fatalf("not migrated: %+v", n)
	}
}

func TestReportPlanAndIPv6Privacy(t *testing.T) {
	e := newTestEngine(t)
	c := e.Config()
	c.Networks["AS64500/aa"] = NetworkPrefs{Kind: "home", Plan: ISPPlan{DownMbps: 80, Contention: 8, CustomerID: "C-999", IPv6: "static"}}
	if err := e.ApplyConfig(c, false); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.net.Key = "AS64500/aa"
	e.adapter.IPv6Global = []string{"2001:db8:aaaa:1::5", "2001:db8:aaaa:1:abcd::9"}
	e.mu.Unlock()
	e.trackIPv6Prefix()
	e.mu.Lock()
	e.adapter.IPv6Global = []string{"2001:db8::7"}
	e.mu.Unlock()
	e.trackIPv6Prefix()
	render := func(privacy bool) string {
		var buf bytes.Buffer
		o := ReportOptions{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Minute), Privacy: privacy, Network: "AS64500/aa"}
		if err := e.WriteReport(&buf, o); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	out := render(false)
	for _, s := range []string{"Your plan vs reality", "80 Mbps", "10 Mbps", "IPv6 prefix changed", "changed 1 time(s)", "C-999"} {
		if !strings.Contains(out, s) {
			t.Errorf("report lacks %q", s)
		}
	}
	out = render(true)
	for _, leak := range []string{"C-999", "2001:db8"} {
		if strings.Contains(out, leak) {
			t.Errorf("privacy report shows %q", leak)
		}
	}
	if ipv6Prefix([]string{"fe80::1", "2001:db8:1:2:3:4:5:6"}) != "2001:db8:1:2::/64" {
		t.Error(ipv6Prefix([]string{"2001:db8:1:2:3:4:5:6"}))
	}
}

func TestRedactIPv6Forms(t *testing.T) {
	in := "At 12:30:45 the address 2001:db8::7 (prefix 2001:db8:aaaa:1::/64, full 2001:0db8:0000:0000:0000:0000:0000:0001, link fe80::1) and 203.0.113.9 via 2606:4700:4700::1111"
	out := redact(in, true)
	for _, leak := range []string{"2001:db8", "2001:0db8", "fe80::1", "203.0.113.9"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, "12:30:45") || !strings.Contains(out, "2606:4700:4700::1111") {
		t.Error("over-redacted:", out)
	}
}
