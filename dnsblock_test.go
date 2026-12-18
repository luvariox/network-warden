package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luvariox/network-warden/internal/helper"
	"github.com/luvariox/network-warden/internal/store"
)

func TestCleanDNSBlock(t *testing.T) {
	c := DNSBlockCfg{Lists: []string{"adguard-dns", "nope", "adguard-dns", "social"},
		Custom: []CustomList{{URL: " https://example.com/list.txt ", On: true}},
		Allow:  []string{"Good.Example.com", "", "good.example.com"}, Block: []string{"https://bad.example.org/page"}}
	if err := cleanDNSBlock(&c); err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Lists, ",") != "adguard-dns,social" || c.Custom[0].Name != "Your list 1" || c.Custom[0].URL != "https://example.com/list.txt" {
		t.Fatalf("%+v", c)
	}
	if strings.Join(c.Allow, ",") != "good.example.com" || c.Block[0] != "bad.example.org" {
		t.Fatalf("%v %v", c.Allow, c.Block)
	}
	for _, bad := range []DNSBlockCfg{
		{Custom: []CustomList{{URL: "http://insecure.example.com"}}},
		{Allow: []string{"not a site"}},
		{Custom: make([]CustomList, 11)},
	} {
		if cleanDNSBlock(&bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	hc := helperDNSConfig(DNSBlockCfg{Lists: []string{"hagezi-tif-mini"}, Custom: []CustomList{{Name: "Mine", URL: "https://x.example/l", On: true}, {Name: "Off", URL: "https://y.example/l"}}})
	if len(hc.Lists) != 2 || hc.Lists[0].ID != "hagezi-tif-mini" || hc.Lists[1].ID != "custom-1" || hc.Allow == nil || hc.Block == nil {
		t.Fatalf("%+v", hc)
	}
	d := defaultConfig().DNSBlock
	if strings.Join(d.Lists, ",") != "adguard-dns,hagezi-tif-mini" {
		t.Error("defaults", d.Lists)
	}
	for _, l := range blockCatalogue { // every list must be one the helper accepts
		c := &helper.DNSConfig{Lists: []helper.DNSList{{ID: l.ID, Name: l.Name, URL: l.URL}}}
		if !strings.HasPrefix(l.URL, "https://") || l.Category == "" || c.Lists[0].ID != strings.ToLower(l.ID) {
			t.Errorf("catalogue entry %s", l.ID)
		}
	}
}

func TestSummarizeHits(t *testing.T) {
	hits := []store.BlockHit{
		{Name: "ads.example.com", List: "Ads", N: 50}, // from the DNS server: ignored when app counts exist
		{Name: "ads.example.com", App: `C:\a\chrome.exe`, List: "Ads", N: 7},
		{Name: "t.example.net", App: `C:\a\chrome.exe`, List: "Ads", N: 3},
		{Name: "ads.example.com", App: `C:\a\game.exe`, List: "Ads", N: 2},
	}
	top, apps := summarizeHits(hits)
	if len(top) != 2 || top[0].Name != "ads.example.com" || top[0].N != 9 {
		t.Fatalf("top %+v", top)
	}
	if len(apps) != 2 || apps[0].Name != "chrome" || apps[0].N != 10 || len(apps[0].Names) != 2 || apps[0].Names[0].N != 7 {
		t.Fatalf("apps %+v", apps)
	}
	// without per-app counts the DNS server's counts are used
	top, apps = summarizeHits(hits[:1])
	if len(top) != 1 || top[0].N != 50 || len(apps) != 0 {
		t.Fatalf("%+v %+v", top, apps)
	}
}

func TestDNSBlockFlow(t *testing.T) {
	e := newTestEngine(t)
	oldS, oldC := usageHelperStatus, dnsHelper
	defer func() { usageHelperStatus, dnsHelper = oldS, oldC }()
	usageHelperStatus = func() helper.Status { return helper.Status{Installed: true, Running: true, Version: "4"} }
	var sent []helper.Request
	enabled := false
	dnsHelper = func(r helper.Request) (*helper.Response, error) {
		sent = append(sent, r)
		resp := &helper.Response{OK: true}
		switch r.Cmd {
		case "dns-on":
			enabled = true
		case "dns-status":
			resp.DNS = &helper.DNSStatus{Enabled: enabled, Running: enabled, Rules: 1000}
		case "dns-stats":
			resp.DNSStats = &helper.DNSStats{Queries: 120, Blocked: 9,
				Hits:    []helper.DNSHit{{Name: "ads.example.com", List: "Ads", N: 9}},
				AppHits: []helper.DNSHit{{Name: "ads.example.com", App: `C:\a\chrome.exe`, List: "Ads", N: 12}}}
		}
		return resp, nil
	}
	cmds := func() string {
		var c []string
		for _, r := range sent {
			c = append(c, r.Cmd)
		}
		sent = nil
		return strings.Join(c, ",")
	}
	e.pollDNSBlock()
	if got := cmds(); got != "dns-config,dns-stats" {
		t.Fatal("first poll", got)
	}
	e.pollDNSBlock()
	if got := cmds(); got != "dns-stats" {
		t.Fatal("settings pushed again although unchanged:", got)
	}
	h := e.Handler(8642)
	post := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://127.0.0.1:8642"+path, bytes.NewReader([]byte(body)))
		r.RemoteAddr, r.Host = simBrowser, "127.0.0.1:8642"
		r.Header.Set(csrfHeader, "1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := post("/api/dnsblock/on", `{}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"enabled":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if got := cmds(); got != "dns-config,dns-on,dns-status" {
		t.Fatal("turning on", got)
	}
	if w := post("/api/dnsblock/allow", `{"name":"https://Ads.Example.com/x"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if c := e.Config().DNSBlock; strings.Join(c.Allow, ",") != "ads.example.com" {
		t.Fatal("allow list", c.Allow)
	}
	if len(sent) != 1 || sent[0].Cmd != "dns-config" || sent[0].DNSConfig.Allow[0] != "ads.example.com" {
		t.Fatalf("allow not sent: %+v", sent)
	}
	sent = nil
	if w := post("/api/dnsblock/settings", `{"lists":["social"],"custom":[{"url":"http://bad"}]}`); w.Code != 400 {
		t.Fatal("bad custom list accepted", w.Code)
	}
	if w := post("/api/dnsblock/pause", `{"minutes":5000}`); w.Code != 400 {
		t.Fatal("bad pause accepted", w.Code)
	}
	// the settings survive a restart
	c, err := loadConfig(e.cfgPath)
	if err != nil || strings.Join(c.DNSBlock.Allow, ",") != "ads.example.com" {
		t.Fatal("saved", err, c.DNSBlock)
	}
	v := e.blockingView(1)
	if v.Queries != 240 || v.Blocked != 18 || len(v.Apps) != 1 || v.Apps[0].N != 24 || v.Status == nil || !v.Status.Enabled {
		t.Fatalf("view %+v", v)
	}
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), "null") {
		t.Error("null in view (the page expects lists):", string(b))
	}
	// without the helper the page says why and nothing is sent
	usageHelperStatus = func() helper.Status { return helper.Status{} }
	if v := e.blockingView(1); v.Available || v.Reason != "needs-helper" || v.Status != nil {
		t.Fatalf("%+v", v)
	}
	if w := post("/api/dnsblock/on", `{}`); w.Code != 409 {
		t.Fatal("on without helper", w.Code)
	}
}
