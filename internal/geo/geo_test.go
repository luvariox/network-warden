package geo

import (
	"net"
	"os"
	"testing"
)

func TestShortOrgName(t *testing.T) {
	cases := map[string]string{
		"AMBERIT-BD-AS - AmberIT Limited, BD": "AmberIT Limited",
		"CLOUDFLARENET, US":                   "CLOUDFLARENET",
		"Google LLC":                          "Google LLC",
		"":                                    "",
	}
	for in, want := range cases {
		if got := ShortOrgName(in); got != want {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
}

func TestParseOrigin(t *testing.T) {
	a := parseOrigin("24342 13335 | 103.4.144.0/22 | BD | apnic | 2013-01-04")
	if a.ASN != "24342" || a.Country != "BD" || a.Prefix != "103.4.144.0/22" {
		t.Fatalf("%+v", a)
	}
}

func TestReverseNibbles(t *testing.T) {
	got := reverseNibbles(net.ParseIP("2001:db8::1").To16())
	want := "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2"
	if got != want {
		t.Fatalf("%s", got)
	}
}

func TestGlossary(t *testing.T) {
	if g := GlossaryFor("bd"); g.GatewayShort != "IIG" || g.Country != "Bangladesh" {
		t.Fatalf("%+v", g)
	}
	if g := GlossaryFor("DE"); g.GatewayShort != "upstream" || g.Country != "Germany" {
		t.Fatalf("%+v", g)
	}
}

func TestIsMine(t *testing.T) {
	w := significantWords("AMBERIT-BD-AS - AmberIT Limited")
	if !isMine("Amber IT Limited", []string{"amber"}) {
		t.Fatal("sponsor match")
	}
	if !isMine("AmberIT Ltd", w) {
		t.Fatalf("words %v", w)
	}
	if isMine("Link3 Technologies", w) {
		t.Fatal("false match")
	}
}

func TestPrivate(t *testing.T) {
	if !IsPrivate(net.ParseIP("100.70.1.1")) || IsPrivate(net.ParseIP("8.8.8.8")) {
		t.Fatal("private detection")
	}
}

// Live lookups (skipped with NW_OFFLINE=1).
func TestLiveLookup(t *testing.T) {
	if os.Getenv("NW_OFFLINE") == "1" {
		t.Skip("offline")
	}
	a := Lookup(net.ParseIP("1.1.1.1"))
	if a.ASN != "13335" {
		t.Fatalf("1.1.1.1 -> %+v", a)
	}
	t.Logf("1.1.1.1 = %+v", a)
}

func TestPrefixSet(t *testing.T) {
	p := NewPrefixSet([]string{"203.0.113.0/24", "198.51.100.0/25", "198.51.100.0/24", "2001:db8::/32", "junk", "10.0.0.0/8"})
	if p.Len() != 4 {
		t.Fatal("merged ranges:", p.Len())
	}
	for ip, want := range map[string]bool{
		"203.0.113.0": true, "203.0.113.255": true, "203.0.114.0": false, "198.51.100.200": true, "198.51.101.1": false,
		"2001:db8:1::5": true, "2001:db9::1": false, "10.200.1.1": true, "11.0.0.1": false, "::ffff:203.0.113.7": true,
	} {
		if got := p.Contains(net.ParseIP(ip)); got != want {
			t.Errorf("%s: got %v", ip, got)
		}
	}
	var empty *PrefixSet
	if empty.Contains(net.ParseIP("1.1.1.1")) {
		t.Error("nil set")
	}
}
