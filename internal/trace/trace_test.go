package trace

import (
	"strings"
	"testing"
)

func TestFirstPersistentLoss(t *testing.T) {
	h := func(ips ...string) []HopStats {
		var out []HopStats
		for i, ip := range ips {
			out = append(out, HopStats{TTL: i + 1, IP: ip})
		}
		return out
	}
	hops := h("a", "b", "c", "d", "e")
	// isolated loss at hop 2 only (router rate-limiting) -> none
	if got := FirstPersistentLoss(hops, []float64{0, 50, 0, 0, 0}, 10); got != 0 {
		t.Fatalf("isolated: %d", got)
	}
	// loss from hop 3 to the end
	if got := FirstPersistentLoss(hops, []float64{0, 0, 20, 25, 30}, 10); got != 3 {
		t.Fatalf("persistent: %d", got)
	}
	// silent hop in the middle is skipped
	hops2 := h("a", "", "c", "d")
	if got := FirstPersistentLoss(hops2, []float64{0, -1, 40, 35}, 10); got != 3 {
		t.Fatalf("silent: %d", got)
	}
	// loss only at last hop
	if got := FirstPersistentLoss(hops, []float64{0, 0, 0, 0, 30}, 10); got != 5 {
		t.Fatalf("last: %d", got)
	}
}

func TestAnalyze(t *testing.T) {
	r := Result{Reached: true, Hops: []Hop{
		{TTL: 1, IP: "192.168.1.1", Recv: 3, Sent: 3, Avg: 1},
		{TTL: 2, IP: "10.0.0.1", Recv: 3, Sent: 3, Avg: 5},
		{TTL: 3, IP: "203.0.113.1", Recv: 1, Sent: 3, Loss: 66, Avg: 60, ASN: "64500", ASName: "EXAMPLE-AS - Example Transit, BD"},
		{TTL: 4, IP: "198.51.100.1", Recv: 1, Sent: 3, Loss: 66, Avg: 62},
	}}
	s := Analyze(r)
	if !strings.Contains(s, "Packet loss starts at hop 3") || !strings.Contains(s, "Example Transit") {
		t.Fatalf("summary: %s", s)
	}
	if !strings.Contains(s, "+55 ms") {
		t.Fatalf("jump: %s", s)
	}
}

func TestCGNAT(t *testing.T) {
	r := Result{Hops: []Hop{{TTL: 1, IP: "192.168.1.1"}, {TTL: 2, IP: "100.70.0.1"}}}
	if v, _ := CGNAT(r); v != "yes" {
		t.Fatal(v)
	}
}
