package helper

import (
	"strings"
	"testing"
	"time"

	"github.com/luvariox/network-warden/internal/dnsfilter"
)

func TestValidDNSConfig(t *testing.T) {
	ok := &DNSConfig{Lists: []DNSList{{ID: "adguard-dns", Name: "AdGuard", URL: "https://example.com/list.txt"}},
		Allow: []string{" Good.Example.com ", "not a name"}, Block: []string{"https://bad.example.com/x"}}
	if err := validDNSConfig(ok); err != nil {
		t.Fatal(err)
	}
	if len(ok.Allow) != 1 || ok.Allow[0] != "good.example.com" || ok.Block[0] != "bad.example.com" {
		t.Fatalf("cleaned %v %v", ok.Allow, ok.Block)
	}
	for _, bad := range []*DNSConfig{
		nil,
		{Lists: []DNSList{{ID: "x", URL: "http://insecure.example.com"}}},
		{Lists: []DNSList{{ID: "../evil", URL: "https://example.com"}}},
		{Lists: []DNSList{{ID: "UPPER", URL: "https://example.com"}}},
		{Allow: make([]string, 5001)},
	} {
		if validDNSConfig(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestDecidePauseAndStats(t *testing.T) {
	r := dnsfilter.NewRules()
	r.AddList("Ads", strings.NewReader("||ads.example.com^\n"))
	dnsb.rules.Store(r)
	dnsb.hits, dnsb.appHits = map[[2]string]int{}, map[[3]string]int{}
	dnsb.queries, dnsb.blocked, dnsb.lastQ, dnsb.lastB = 0, 0, 0, 0
	defer func() { dnsb.rules.Store(nil); dnsb.paused.Store(0) }()

	if b, l := decide("x.ads.example.com"); !b || l != "Ads" {
		t.Fatal("not blocked", l)
	}
	if b, _ := decide(selfTestName); !b {
		t.Fatal("self-test name must always be answered locally")
	}
	for _, n := range []string{"x.ads.example.com", "x.ads.example.com", "ok.example.com", selfTestName} {
		b, l := decide(n)
		onQuery(n, b, l)
	}
	dnsb.paused.Store(time.Now().Add(time.Minute).UnixMilli())
	if b, _ := decide("x.ads.example.com"); b {
		t.Fatal("blocked while paused")
	}
	if b, _ := decide(selfTestName); !b {
		t.Fatal("self-test must work while paused")
	}
	st := dnsDrain()
	if st.Queries != 3 || st.Blocked != 2 || len(st.Hits) != 1 || st.Hits[0].N != 2 || st.Hits[0].Name != "x.ads.example.com" {
		t.Fatalf("%+v", st)
	}
	if again := dnsDrain(); again.Queries != 0 || len(again.Hits) != 0 {
		t.Fatalf("not reset: %+v", again)
	}
}

func TestUpstreams(t *testing.T) {
	defer dnsb.upstreams.Store(nil)
	updateUpstreams([]savedDNS{
		{GUID: "not-a-guid", V4: []string{"192.0.2.53", "127.0.0.1"}, V6: []string{"2001:db8::53", "::1"}},
		{GUID: "{00000000-0000-0000-0000-000000000000}", V4: []string{"192.0.2.53"}},
	})
	got := currentUpstreams()
	if strings.Join(got, ",") != "192.0.2.53,2001:db8::53" || dnsb.fallback.Load() {
		t.Fatalf("upstreams %v", got)
	}
	updateUpstreams([]savedDNS{{GUID: "bad"}})
	if !dnsb.fallback.Load() || strings.Join(currentUpstreams(), ",") != strings.Join(fallbackDNS, ",") {
		t.Fatal("fallback not used", currentUpstreams())
	}
	if strings.Join(splitServers("1.1.1.1, 8.8.8.8 9.9.9.9;"), "|") != "1.1.1.1|8.8.8.8|9.9.9.9" {
		t.Fatal("split")
	}
	if !pointsAtUs(adapterInfo{V4: "127.0.0.1,::1"}) || pointsAtUs(adapterInfo{V4: "192.168.1.1"}) || pointsAtUs(adapterInfo{}) {
		t.Fatal("pointsAtUs")
	}
}
