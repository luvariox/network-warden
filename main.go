// Network Warden watches your internet connection from your Windows PC and tells
// you, in plain language, what is wrong and whose fault it is.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/luvariox/network-warden/internal/helper"
	"github.com/luvariox/network-warden/internal/store"
	"github.com/luvariox/network-warden/internal/tray"
	"github.com/luvariox/network-warden/internal/win"
)

func init() {
	// The Win32 message loop must stay on the main OS thread.
	runtime.LockOSThread()
}

// singleInstance allows one running copy per data folder: a second start of the
// same copy just opens its dashboard, while a portable copy elsewhere can run.
func singleInstance(dataDir string, defaultDir bool) bool {
	// 2.0.0-beta.1 used one name for every copy; it always used the default folder
	if defaultDir {
		legacy, _ := windows.UTF16PtrFromString(`Local\NetworkWardenSingleInstance`)
		if h, err := windows.OpenMutex(windows.SYNCHRONIZE, false, legacy); err == nil {
			windows.CloseHandle(h)
			return false
		}
	}
	return claimMutex(instanceName(dataDir))
}

func instanceName(dataDir string) string {
	f := fnv.New32a()
	f.Write([]byte(strings.ToLower(filepath.Clean(dataDir))))
	return fmt.Sprintf(`Local\NetworkWardenSingleInstance-%08x`, f.Sum32())
}

// instanceLock is the held single-instance mutex; closed before an update restart.
var instanceLock windows.Handle

// claimMutex holds a named mutex for the life of the process (false if taken).
func claimMutex(name string) bool {
	p, _ := windows.UTF16PtrFromString(name)
	h, err := windows.CreateMutex(nil, false, p)
	if err == windows.ERROR_ALREADY_EXISTS {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return false
	}
	instanceLock = h
	return err == nil
}

func main() {
	background := flag.Bool("background", false, "start without opening the dashboard")
	helperMode := flag.String("helper", "", "internal: run the elevated firewall helper (install|uninstall|service)")
	helperUser := flag.String("user", "", "internal: SID of the user the firewall helper serves")
	flag.Parse()
	if *helperMode != "" {
		os.Exit(helper.Main(*helperMode, *helperUser))
	}

	debug.SetGCPercent(50)
	debug.SetMemoryLimit(96 << 20)

	base := baseDir()
	dataDir := filepath.Join(base, "data")
	os.MkdirAll(dataDir, 0o755)
	if lf, err := os.OpenFile(filepath.Join(dataDir, "networkwarden.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		if st, _ := lf.Stat(); st != nil && st.Size() > 4<<20 {
			lf.Truncate(0)
		}
		log.SetOutput(lf)
	}
	cfgPath := filepath.Join(base, "networkwarden.json")
	cfg, firstRun, migrated := loadOrMigrateConfig(cfgPath, base)
	url := fmt.Sprintf("http://127.0.0.1:%d/", cfg.DashboardPort)

	if !singleInstance(dataDir, base == filepath.Join(os.Getenv("LOCALAPPDATA"), "NetworkWarden")) && !takeOver(base, cfg.DashboardPort, dataDir) {
		win.OpenURL(url)
		return
	}
	if cfg.StartWithWindows != win.AutostartEnabled("NetworkWarden") {
		if err := win.SetAutostart("NetworkWarden", cfg.StartWithWindows, "--background"); err != nil {
			log.Printf("autostart: %v", err)
		}
	}
	if migrated && win.AutostartEnabled("NetPulse") {
		// Network Warden replaces NetPulse: move its "start with Windows" entry over.
		win.SetAutostart("NetPulse", false, "")
		if !cfg.StartWithWindows {
			cfg.StartWithWindows = true
			saveConfig(cfgPath, cfg)
			win.SetAutostart("NetworkWarden", true, "--background")
		}
	}

	st, err := store.Open(dataDir)
	if err != nil {
		win.MessageBox("Network Warden", "The data file could not be opened:\n"+err.Error()+"\n\nIs another copy running from a different folder?")
		return
	}
	importLegacy(st, base, dataDir)
	eng := NewEngine(cfg, cfgPath, dataDir, st)
	eng.usage.restore(st.GetMeta("usage"))
	loadOUI(dataDir)

	ln, err := listen(cfg.DashboardPort, cfg.Dashboard.AllowLAN)
	if err != nil {
		// Port taken (often by the old NetPulse): quietly use the next free one and remember it.
		for p := cfg.DashboardPort + 1; p < cfg.DashboardPort+40 && err != nil; p++ {
			if ln, err = listen(p, cfg.Dashboard.AllowLAN); err == nil {
				log.Printf("port %d busy, dashboard moved to %d", cfg.DashboardPort, p)
				c := eng.Config()
				c.DashboardPort = p
				eng.ApplyConfig(c, true)
				cfg.DashboardPort = p
				url = fmt.Sprintf("http://127.0.0.1:%d/", p)
			}
		}
	}
	if err != nil {
		win.MessageBox("Network Warden", "The dashboard couldn't start because no local port was free.\nMonitoring and the tray icon still run.")
	}
	var srv *http.Server
	if err == nil {
		srv = &http.Server{Handler: eng.Handler(cfg.DashboardPort), ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
		go srv.Serve(ln)
	}

	var t *tray.Tray
	t = tray.NewTray(func() []tray.MenuItem {
		s := eng.State(false)
		paused := eng.Paused()
		head := s.Diag.Headline
		if len([]rune(head)) > 60 {
			head = string([]rune(head)[:60]) + "…"
		}
		items := []tray.MenuItem{{Label: "Network Warden — " + head, Disabled: true}}
		if s.Net.Name != "" {
			items = append(items, tray.MenuItem{Label: "Network: " + s.Net.Name, Disabled: true})
		}
		c := eng.Config()
		items = append(items,
			tray.MenuItem{Label: "-"},
			tray.MenuItem{Label: "Open dashboard", OnClick: func() { win.OpenURL(url) }},
			tray.MenuItem{Label: "Run a speed test", Disabled: s.Speed.Running, OnClick: func() {
				if eng.speed.Start("tray", "") == nil {
					win.OpenURL(url + "speed")
				}
			}},
			tray.MenuItem{Label: "Pause monitoring", Checked: paused, OnClick: func() { eng.SetPaused(!paused) }},
			tray.MenuItem{Label: "Windows notifications", Checked: c.Notify.Enabled, OnClick: func() {
				c := eng.Config()
				c.Notify.Enabled = !c.Notify.Enabled
				eng.ApplyConfig(c, false)
			}},
			tray.MenuItem{Label: "Start with Windows", Checked: win.AutostartEnabled("NetworkWarden"), OnClick: func() {
				c := eng.Config()
				c.StartWithWindows = !win.AutostartEnabled("NetworkWarden")
				eng.ApplyConfig(c, false)
			}},
			tray.MenuItem{Label: "Open data folder", OnClick: func() { win.OpenURL(dataDir) }},
			tray.MenuItem{Label: "-"},
			tray.MenuItem{Label: "Quit Network Warden", OnClick: func() { t.Quit() }},
		)
		return items
	}, func() { win.OpenURL(url) })

	eng.onState = t.SetState
	eng.notify = t.Notify
	var pending struct{ exe, version string }
	eng.restartForUpdate = func(newExe, version string) {
		pending.exe, pending.version = newExe, version
		t.Quit()
	}
	eng.afterStart()
	detail := fmt.Sprintf("Version %s", appVersion)
	if migrated {
		detail += " · settings and history moved over from NetPulse"
	}
	eng.addEvent(store.Event{Level: "info", Kind: "start", Title: "Network Warden started", Detail: detail})
	eng.Run()
	if (firstRun || !cfg.SetupDone || cfg.OpenDashboardOnStart) && !*background {
		go func() { time.Sleep(1200 * time.Millisecond); win.OpenURL(url) }()
	}
	var once sync.Once
	shutdown := func(why string) {
		once.Do(func() {
			// orderly shutdown: nothing measured is lost
			eng.flushMinutes()
			eng.saveBaselines()
			eng.saveUsage()
			eng.addEvent(store.Event{Level: "info", Kind: "start", Title: "Network Warden stopped", Detail: why})
			if err := st.Close(); err != nil {
				log.Printf("close: %v", err)
			}
		})
	}
	tray.OnEndSession = func() { shutdown("Windows shut down or you signed out") }
	tray.OnSwitch = func() { shutdown("Closed so a newer copy could take over") }
	t.Run() // blocks until Quit
	if pending.exe == "" {
		shutdown("Quit from the tray")
		return
	}
	eng.Stop()
	shutdown("Restarting to install version " + pending.version)
	// free the port and the single-instance lock so the new copy can take them
	if srv != nil {
		srv.Close()
	}
	windows.CloseHandle(instanceLock)
	exe, _ := os.Executable()
	err = swapAndRestart(exe, pending.exe, pending.version, dataDir, startExe, cameUp(instanceName(dataDir), 8*time.Second, 40*time.Second))
	if err != nil {
		log.Printf("update: %v", err)
	}
}

// loadOrMigrateConfig loads networkwarden.json, or migrates NetPulse's config.json,
// or creates defaults. A broken file is kept aside, never silently overwritten.
func loadOrMigrateConfig(path, base string) (cfg *Config, firstRun, migrated bool) {
	cfg, err := loadConfig(path)
	if err == nil {
		return cfg, false, false
	}
	if !os.IsNotExist(err) {
		bad := path + ".broken-" + time.Now().Format("20060102-150405")
		os.Rename(path, bad)
		win.MessageBox("Network Warden", "The settings file could not be read:\n"+err.Error()+"\n\nIt was renamed to "+filepath.Base(bad)+" and default settings are used.")
		cfg = defaultConfig()
		saveConfig(path, cfg)
		return cfg, true, false
	}
	cfg = defaultConfig()
	for _, old := range legacyDirs(base) {
		if c, ok := migrateV1Config(filepath.Join(old, "config.json"), cfg); ok {
			cfg, migrated = c, true
			break
		}
	}
	saveConfig(path, cfg)
	return cfg, true, migrated
}

// legacyDirs are places NetPulse v1 may have kept its files.
func legacyDirs(base string) []string {
	dirs := []string{base, filepath.Join(os.Getenv("LOCALAPPDATA"), "NetPulse")}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	return dirs
}

// migrateV1Config carries over user choices from NetPulse: notification settings,
// thresholds, the dashboard port, autostart, and custom targets.
func migrateV1Config(path string, def *Config) (*Config, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var old struct {
		DashboardPort        int  `json:"dashboardPort"`
		OpenDashboardOnStart bool `json:"openDashboardOnStart"`
		StartWithWindows     bool `json:"startWithWindows"`
		RetentionDays        int  `json:"retentionDays"`
		Notify               struct {
			Enabled, OnRecovery, OnOutage, OnLocal, OnISP, OnRegions, OnServices, OnChanges, QuietHours bool
			QuietStart, QuietEnd                                                                        string
			CooldownMin                                                                                 int
		} `json:"notify"`
		Thresholds Thresholds `json:"thresholds"`
		Targets    []Target   `json:"targets"`
	}
	if json.Unmarshal(b, &old) != nil {
		return nil, false
	}
	c := def.clone()
	if old.DashboardPort >= 1024 {
		c.DashboardPort = old.DashboardPort
	}
	c.OpenDashboardOnStart, c.StartWithWindows = old.OpenDashboardOnStart, old.StartWithWindows
	if old.RetentionDays > 0 {
		c.Retention.MinuteDays = old.RetentionDays
	}
	n := old.Notify
	c.Notify.Enabled, c.Notify.OnRecovery = n.Enabled, n.OnRecovery
	c.Notify.Categories["outage"], c.Notify.Categories["local"], c.Notify.Categories["isp"] = n.OnOutage, n.OnLocal, n.OnISP
	c.Notify.Categories["regions"], c.Notify.Categories["apps"], c.Notify.Categories["changes"] = n.OnRegions, n.OnServices, n.OnChanges
	c.Notify.QuietHours, c.Notify.CooldownMin = n.QuietHours, n.CooldownMin
	if n.QuietStart != "" {
		c.Notify.QuietStart, c.Notify.QuietEnd = n.QuietStart, n.QuietEnd
	}
	if old.Thresholds.WindowSec > 0 {
		c.Thresholds = old.Thresholds
	}
	// keep targets the user added themselves (not in the v1 or v2 catalogue)
	_, cat := catalogue()
	known := map[string]bool{}
	for _, id := range v1BuiltinTargets {
		known[id] = true
	}
	for _, t := range cat {
		known[t.ID] = true
	}
	groups := map[string]bool{}
	for _, g := range c.Groups {
		groups[g.ID] = true
	}
	for _, t := range old.Targets {
		if known[t.ID] || t.Auto || strings.HasPrefix(t.ID, "auto-") {
			continue
		}
		if !groups[t.Group] {
			t.Group = "services"
		}
		t.Tier = 0
		c.Targets = append(c.Targets, t)
	}
	if c.validate() != nil {
		return nil, false
	}
	return c, true
}

func importLegacy(st *store.Store, base, dataDir string) {
	if st.GetMeta("legacy_import_done") == "1" {
		return
	}
	for _, d := range legacyDirs(base) {
		old := filepath.Join(d, "data")
		if _, err := os.Stat(filepath.Join(old, "events.jsonl")); err != nil {
			continue
		}
		stats, err := st.ImportLegacy(old, func(name string) string {
			key := "legacy/" + strings.ToLower(strings.Join(strings.Fields(name), "-"))
			if name == "" {
				key = "legacy/unknown"
			}
			st.SaveNetwork(key, NetworkProfile{Key: key, Name: nonEmpty(name, "Unknown network") + " (NetPulse)", Legacy: true})
			return key
		})
		if err != nil {
			log.Printf("legacy import: %v", err)
			continue
		}
		log.Printf("imported NetPulse data from %s: %+v", old, stats)
		break
	}
	st.SetMeta("legacy_import_done", "1")
}

// v1BuiltinTargets are NetPulse's own default servers; only targets the user added
// themselves are carried over (the v2 catalogue replaces the rest).
var v1BuiltinTargets = strings.Fields(`bd-amber bd-dot edge-cf edge-google edge-quad9 dns-cf dns-google dns-quad9
	web-google web-youtube web-cf web-captive in-bom in-del in-blr in-aws sg-vultr sg-hetzner sg-aws jp-vultr jp-aws
	eu-fra eu-lon eu-hetzner eu-ams eu-ovh eu-aws us-nj us-sjc us-ash us-chi us-aws svc-google svc-youtube
	svc-facebook svc-whatsapp svc-m365 svc-teams svc-zoom svc-meet svc-github svc-discord svc-ytlive svc-twitch
	svc-netflix svc-slack game-steam-sgp game-steam-bom game-steam-maa game-steam-hkg game-steam-dxb game-steam-fra game-aws-sg`)
