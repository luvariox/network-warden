package main

import (
	"os"
	"testing"

	"github.com/luvariox/network-warden/internal/geo"
	"github.com/luvariox/network-warden/internal/speed"
)

// TestSpeedRoutesLive shows which in-country speed test servers answer from
// this connection and which route each one is on. Needs the internet:
//
//	NW_LIVE=1 NW_COUNTRY=BD NW_ASN=<your AS number> go test -run TestSpeedRoutesLive -v .
func TestSpeedRoutesLive(t *testing.T) {
	if os.Getenv("NW_LIVE") == "" {
		t.Skip("set NW_LIVE=1")
	}
	cc := os.Getenv("NW_COUNTRY")
	list, err := speed.OoklaServers(geo.CountryName(cc), 10, true)
	if err != nil {
		t.Fatal(err)
	}
	up := reachableServers(list)
	classifyRoutes(up, os.Getenv("NW_ASN"), lookupASN)
	up = append(ispServers(up, os.Getenv("NW_ISP"), os.Getenv("NW_ASN")), up...)
	t.Logf("%d of %d servers answer", len(up), len(list))
	for _, s := range up {
		t.Logf("%-9s %s (%s) — %s", s.Route, s.Name, s.Location, s.Note)
	}
	t.Log("cache:", cacheNote(speed.GoogleCache.Host, os.Getenv("NW_ASN"), lookupASN))
}
