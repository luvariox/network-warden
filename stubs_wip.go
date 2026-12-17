package main

import (
	"net/http"
	"sort"

	"github.com/luvariox/network-warden/internal/geo"
)

// Temporary placeholders while network watch, routers and the firewall are built.

type LanView struct{}

type HelperStatus struct {
	Installed bool `json:"installed"`
	Running   bool `json:"running"`
}

func (e *Engine) lanView() *LanView                                               { return nil }
func (e *Engine) lanTick(*Config)                                                 {}
func (e *Engine) lanNetworkChanged()                                              {}
func ouiLookup(string) string                                                     { return "" }
func helperStatus() HelperStatus                                                  { return HelperStatus{} }
func (e *Engine) registerLanRoutes(api, post func(string, http.HandlerFunc))      {}
func (e *Engine) registerFirewallRoutes(api, post func(string, http.HandlerFunc)) {}

func countryList() []map[string]string {
	var out []map[string]string
	for code, name := range geo.Countries() {
		out = append(out, map[string]string{"code": code, "name": name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["name"] < out[j]["name"] })
	return out
}

func runHelper(mode string) int { return 1 }
