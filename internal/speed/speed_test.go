package speed

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGradeAndRPM(t *testing.T) {
	if Grade(3) != "A+" || Grade(45) != "B" || Grade(500) != "F" {
		t.Fatal("grades")
	}
	if r, l := RPM(50); r != 1200 || l != "High" {
		t.Fatal(r, l)
	}
	if r, l := RPM(400); r != 150 || l != "Low" {
		t.Fatal(r, l)
	}
}

func TestStability(t *testing.T) {
	if s := StabilityScore([]float64{100, 100, 100, 100}); s != 100 {
		t.Fatal(s)
	}
	if s := StabilityScore([]float64{10, 200, 5, 190}); s > 20 {
		t.Fatal(s)
	}
}

func TestPlanAndEstimate(t *testing.T) {
	q := Options{Mode: Quick, PlanDownMbps: 100, PlanUpMbps: 100}
	if len(q.Plan()) != 2 {
		t.Fatal(q.Plan())
	}
	// 100 Mbps * 6 s / 8 = 75 MB each way
	if e := q.EstimateMB(); e != 150 {
		t.Fatal(e)
	}
	f := Options{Mode: Full, AllowMLab: true, Domestic: []Server{{Name: "ISP"}}, International: []Server{{Name: "SG"}}}
	if n := len(f.Plan()); n != 8 {
		t.Fatalf("full plan %d", n)
	}
	noM := Options{Mode: Full}
	for _, p := range noM.Plan() {
		if p.Provider == "mlab" {
			t.Fatal("M-Lab must be opt-in")
		}
	}
}

func TestTransferAgainstLocalServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			io.Copy(io.Discard, r.Body)
			return
		}
		buf := make([]byte, 64<<10)
		for i := 0; i < 400; i++ {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	local := Server{Provider: "test", Name: "local", DownURL: srv.URL + "/down", UpURL: srv.URL + "/up"}
	old := Cloudflare
	Cloudflare = local
	defer func() { Cloudflare = old }()
	var stages []string
	res := Run(context.Background(), Options{Mode: Quick, PhaseSec: 2, Streams: 2, PingIP: net.IPv4(127, 0, 0, 1)}, func(p Progress) {
		if len(stages) == 0 || stages[len(stages)-1] != p.Phase {
			stages = append(stages, p.Phase)
		}
	})
	if res.Error != "" || res.DownMbps <= 0 || res.UpMbps <= 0 {
		t.Fatalf("%+v", res)
	}
	if res.DataMB <= 0 || len(res.Phases) != 2 || res.Grade == "" {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(strings.Join(stages, "|"), "Download from local") {
		t.Fatal(stages)
	}
}

func TestStopEarly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	res := Run(ctx, Options{Mode: Full, PingIP: net.IPv4(127, 0, 0, 1)}, nil)
	if !res.Stopped || time.Since(start) > 3*time.Second {
		t.Fatalf("%+v", res)
	}
}
