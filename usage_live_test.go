package main

import (
	"os"
	"testing"

	"github.com/luvariox/network-warden/internal/geo"
)

// TestRangesLive downloads the ISP and country address lists:
//
//	NW_LIVE=1 NW_ASN=<AS number> NW_COUNTRY=BD go test -run TestRangesLive -v .
func TestRangesLive(t *testing.T) {
	if os.Getenv("NW_LIVE") == "" {
		t.Skip("set NW_LIVE=1")
	}
	isp, err := geo.AnnouncedPrefixes(os.Getenv("NW_ASN"))
	if err != nil || len(isp) == 0 {
		t.Fatal("isp", err, len(isp))
	}
	cc, err := geo.CountryPrefixes(os.Getenv("NW_COUNTRY"))
	if err != nil || len(cc) == 0 {
		t.Fatal("country", err, len(cc))
	}
	ispSet, ccSet := geo.NewPrefixSet(isp), geo.NewPrefixSet(cc)
	t.Logf("ISP: %d prefixes (%d ranges); country: %d prefixes (%d ranges)", len(isp), ispSet.Len(), len(cc), ccSet.Len())
}
