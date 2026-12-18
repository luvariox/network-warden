package main

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/luvariox/network-warden/internal/geo"
	"github.com/luvariox/network-warden/internal/helper"
	"github.com/luvariox/network-warden/internal/store"
)

func TestClassifyIP(t *testing.T) {
	isp := geo.NewPrefixSet([]string{"203.0.113.0/24", "2001:db8:aa::/48"})
	nation := geo.NewPrefixSet([]string{"198.51.100.0/24", "203.0.113.0/24"})
	for ip, want := range map[string]string{
		"203.0.113.5": classISP, "2001:db8:aa::1": classISP, "198.51.100.7": classCountry, "8.8.8.8": classIntl,
		"192.168.1.10": classLAN, "fe80::1": classLAN, "100.64.1.1": classLAN, "224.0.0.251": classLAN,
	} {
		if got := classifyIP(net.ParseIP(ip), isp, nation); got != want {
			t.Errorf("%s: %s, want %s", ip, got, want)
		}
	}
	if got := classifyIP(net.ParseIP("8.8.8.8"), nil, nil); got != classUnknown {
		t.Error("no lists yet should be unknown, got", got)
	}
}

func TestHelperVersionCheck(t *testing.T) {
	for v, want := range map[string]bool{"3": false, "4": true, "10": true, "": false, "x": false} {
		if got := helperCanCount(helper.Status{Running: true, Version: v}); got != want {
			t.Errorf("%q: %v", v, got)
		}
	}
	if helperCanCount(helper.Status{Running: false, Version: "4"}) {
		t.Error("stopped helper")
	}
}

func TestAppUsageCollection(t *testing.T) {
	e := newTestEngine(t)
	e.mu.Lock()
	e.net.Key, e.net.ASN, e.net.Country = "AS64500/aa", "64500", "BD"
	e.mu.Unlock()
	usageRanges.Lock()
	usageRanges.asn, usageRanges.cc, usageRanges.loadedAt = "64500", "BD", time.Now()
	usageRanges.isp = geo.NewPrefixSet([]string{"203.0.113.0/24"})
	usageRanges.nation = geo.NewPrefixSet([]string{"198.51.100.0/24", "203.0.113.0/24"})
	usageRanges.Unlock()
	defer func() {
		usageRanges.Lock()
		usageRanges.asn, usageRanges.cc, usageRanges.isp, usageRanges.nation = "", "", nil, nil
		usageRanges.Unlock()
	}()
	oldS, oldC := usageHelperStatus, usageHelperCall
	defer func() { usageHelperStatus, usageHelperCall = oldS, oldC }()
	usageHelperStatus = func() helper.Status { return helper.Status{Installed: true, Running: true, Version: "4"} }
	torrent := `C:\Apps\qBittorrent\qbittorrent.exe`
	usageHelperCall = func(r helper.Request) (*helper.Response, error) {
		if r.Cmd != "net-usage" {
			t.Fatal(r.Cmd)
		}
		return &helper.Response{OK: true, Usage: []helper.UsageEntry{
			{Path: torrent, IP: "203.0.113.9", In: 3 << 20, Out: 1 << 20}, // ISP peer
			{Path: torrent, IP: "198.51.100.4", In: 2 << 20, Out: 0},      // in-country peer
			{Path: torrent, IP: "8.8.4.4", In: 1 << 20, Out: 1 << 20},     // abroad
			{Path: `C:\Windows\System32\svchost.exe`, IP: "192.168.1.1", In: 1000, Out: 1000},
			{Path: "", IP: "", In: 500, Out: 0},                         // overflow from an ended process
			{Path: torrent, IP: "127.0.0.1", In: 9 << 20, Out: 9 << 20}, // loopback: not counted
			{Path: torrent, IP: "::1", In: 9 << 20, Out: 9 << 20},
		}}, nil
	}
	e.pollAppUsage()
	e.pollAppUsage() // counts add up
	v := e.appUsageView(1, "")
	if !v.Available || len(v.Apps) != 3 {
		t.Fatalf("%+v", v)
	}
	top := v.Apps[0]
	if top.Name != "qbittorrent" || top.Rx != 12<<20 || top.Tx != 4<<20 {
		t.Fatalf("top app %+v", top)
	}
	if top.ByClass[classISP] != 8<<20 || top.ByClass[classCountry] != 4<<20 || top.ByClass[classIntl] != 4<<20 {
		t.Fatalf("classes %+v", top.ByClass)
	}
	if v.Totals[classLAN] != 4000 || v.Totals[classUnknown] != 1000 || len(v.Days) != 1 {
		t.Fatalf("totals %+v days %d", v.Totals, len(v.Days))
	}
	names := map[string]bool{}
	for _, a := range v.Apps {
		names[a.Name] = true
	}
	if !names["Windows services (svchost)"] || !names["(ended process)"] {
		t.Error(names)
	}
	// without the helper the page explains why
	usageHelperStatus = func() helper.Status { return helper.Status{} }
	if v := e.appUsageView(7, ""); v.Available || v.Reason != "needs-helper" {
		t.Errorf("%+v", v.Reason)
	}
}

func TestUnusualUse(t *testing.T) {
	today := time.Date(2026, 12, 18, 0, 0, 0, 0, time.Local).UnixMilli()
	day := int64(24 * time.Hour / time.Millisecond)
	var rows []store.AppUsageRow
	for i := 1; i <= 7; i++ {
		rows = append(rows, store.AppUsageRow{Day: today - int64(i)*day, App: `C:\a\sync.exe`, Rx: 200 << 20})
		rows = append(rows, store.AppUsageRow{Day: today - int64(i)*day, App: `C:\a\game.exe`, Rx: 2 << 30})
	}
	rows = append(rows,
		store.AppUsageRow{Day: today, App: `C:\a\sync.exe`, Rx: 3 << 30}, // 15x usual: flag
		store.AppUsageRow{Day: today, App: `C:\a\game.exe`, Rx: 3 << 30}, // 1.5x usual: fine
		store.AppUsageRow{Day: today, App: `C:\a\new.exe`, Rx: 5 << 30},  // no history: not judged
	)
	got := unusualApps(rows, today)
	if len(got) != 1 || !strings.HasSuffix(got[0].app, "sync.exe") || got[0].usual != 200<<20 {
		t.Fatalf("%+v", got)
	}
	if humanBytes(3<<30) != "3.0 GB" || humanBytes(5<<20) != "5 MB" {
		t.Error(humanBytes(3<<30), humanBytes(5<<20))
	}
}

func TestAppUsageDefaultsForOldSettings(t *testing.T) {
	path := t.TempDir() + "/old.json"
	if err := os.WriteFile(path, []byte(`{"checks":{"thisPc":true},"notify":{"categories":{"outage":true}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Checks.AppUsage || !c.Notify.Categories["usage"] {
		t.Errorf("appUsage %v, usage alerts %v", c.Checks.AppUsage, c.Notify.Categories["usage"])
	}
}

func TestFullTestDataLimit(t *testing.T) {
	e := newTestEngine(t)
	for _, c := range []struct {
		mode, metered string
		cfgMB, want   float64
	}{
		{"full", "unrestricted", 0, 0}, // full runs every measurement fully
		{"full", "", 0, 0},             // unknown counts as unmetered
		{"full", "fixed", 0, 1200},     // metered: keep the limit
		{"full", "variable", 0, 1200},
		{"quick", "unrestricted", 0, 400}, // lighter tests keep theirs
		{"standard", "unrestricted", 0, 800},
		{"full", "unrestricted", 500, 500}, // a chosen limit always wins
		{"full", "unrestricted", -1, 0},    // "no limit"
	} {
		e.mu.Lock()
		e.net.Metered = c.metered
		e.cfg.Speed.MaxTestMB = c.cfgMB
		e.mu.Unlock()
		if got := e.speed.options(c.mode).MaxMB; got != c.want {
			t.Errorf("%+v: limit %.0f", c, got)
		}
	}
}
