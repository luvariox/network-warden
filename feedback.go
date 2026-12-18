package main

// Feedback: the dashboard builds a GitHub issue from what the user typed plus
// this short, non-identifying summary of the app (no IP addresses, network
// names, device names or secrets). The user sends it from their own browser.

import (
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

func windowsVersion() string {
	v := windows.RtlGetVersion()
	name := "Windows 10"
	if v.BuildNumber >= 22000 {
		name = "Windows 11"
	}
	return fmt.Sprintf("%s (build %d)", name, v.BuildNumber)
}

// feedbackInfo is the "App information" block attached to feedback.
func (e *Engine) feedbackInfo() string {
	e.mu.RLock()
	cfg := e.cfg
	kind, vpn := e.adapter.Kind, e.adapter.VPN
	level, started := e.diag.Level, e.started
	prefs := cfg.netPrefs(e.net.Key)
	country := e.net.Country
	e.mu.RUnlock()
	h := helperStatus()
	yes := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	helperTxt := "not installed"
	if h.Installed {
		helperTxt = "installed, v" + h.Version
		if !h.Running {
			helperTxt += " (not running)"
		}
	}
	router := "off"
	if prefs.RouterAccess {
		router = nonEmpty(prefs.Router.Type, "on")
	}
	lines := []string{
		"Network Warden " + appVersion,
		windowsVersion() + ", " + runtime.GOARCH,
		"Monitoring level: " + cfg.Preset,
		"Connection: " + nonEmpty(kind, "unknown") + map[bool]string{true: " (VPN active)", false: ""}[vpn],
		"Country: " + nonEmpty(country, "unknown"),
		"Status now: " + nonEmpty(level, "unknown"),
		"Firewall helper: " + helperTxt,
		"Network watch: " + yes(prefs.Watch) + ", router access: " + router,
		"Running for: " + humanDur(time.Since(started).Round(time.Minute)),
	}
	return strings.Join(lines, "\n")
}

func (e *Engine) registerFeedbackRoutes(api func(string, http.HandlerFunc)) {
	api("/api/feedback/info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"info": e.feedbackInfo(), "repo": "https://github.com/luvariox/network-warden"})
	})
}
