package speed

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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
	defer closeFast(srv)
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

func TestEstimateUsesMeasuredSpeedAndLimit(t *testing.T) {
	q := Options{Mode: Quick, PlanDownMbps: 50, KnownDownMbps: 900, KnownUpMbps: 400}
	// 900*6/8 + 400*6/8 = 675 + 300
	if e := q.EstimateMB(); e != 975 {
		t.Fatal(e)
	}
	q.MaxMB = 400
	if e := q.EstimateMB(); e != 400 {
		t.Fatal("estimate must not exceed the limit", e)
	}
	if e := (Options{Mode: Quick}).EstimateMB(); e != 113 { // unknown line: assume 100/50 Mbps
		t.Fatal(e)
	}
}

func fastServer(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			io.Copy(io.Discard, r.Body)
			return
		}
		buf := make([]byte, 64<<10)
		for i := 0; i < 16000 && r.Context().Err() == nil; i++ { // up to 1 GB
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
}

func closeFast(s *httptest.Server) {
	s.CloseClientConnections()
	s.Close()
}

func TestDataLimitIsEnforced(t *testing.T) {
	srv := fastServer(t)
	defer closeFast(srv)
	old := Cloudflare
	Cloudflare = Server{Provider: "test", Name: "local", DownURL: srv.URL + "/down", UpURL: srv.URL + "/up"}
	defer func() { Cloudflare = old }()
	res := Run(context.Background(), Options{Mode: Quick, PhaseSec: 5, Streams: 4, MaxMB: 60, PingIP: net.IPv4(127, 0, 0, 1)}, nil)
	if res.Error != "" || res.DownMbps <= 0 {
		t.Fatalf("%+v", res)
	}
	// localhost moves GB/s, so without the limit this would be many GB
	if res.DataMB > 60*1.5 {
		t.Fatalf("used %.0f MB with a 60 MB limit", res.DataMB)
	}
	if !res.Phases[0].Limited {
		t.Fatal("phase not marked as limited")
	}
	// cut-short measurements don't judge loss and stability
	for _, p := range res.Phases {
		if p.Limited && p.Seconds < MinJudgeSec && !p.Short {
			t.Fatalf("a %.1f s measurement was used to judge loss: %+v", p.Seconds, p)
		}
	}
	if !res.NoLoadVerdict {
		t.Fatal("result judged loss/stability from cut-short measurements only")
	}
	if _, err := json.Marshal(res); err != nil {
		t.Fatal(err)
	}
}

func TestStopDuringTransfer(t *testing.T) {
	srv := fastServer(t)
	defer closeFast(srv)
	old := Cloudflare
	Cloudflare = Server{Provider: "test", Name: "local", DownURL: srv.URL + "/down", UpURL: srv.URL + "/up"}
	defer func() { Cloudflare = old }()
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan time.Time, 1)
	go func() {
		time.Sleep(4500 * time.Millisecond) // 3 s idle ping, then mid-download
		stopped <- time.Now()
		cancel()
	}()
	res := Run(ctx, Options{Mode: Full, PhaseSec: 20, Streams: 2, PingIP: net.IPv4(127, 0, 0, 1)}, nil)
	if d := time.Since(<-stopped); d > 2*time.Second {
		t.Fatalf("took %v to stop", d)
	}
	if !res.Stopped || len(res.Phases) > 1 {
		t.Fatalf("%+v", res)
	}
}

func TestSanitize(t *testing.T) {
	r := Result{Stability: math.NaN(), RPMLabel: "x", Phases: []Phase{{Mbps: math.Inf(1)}}}
	r.sanitize()
	if _, err := json.Marshal(r); err != nil {
		t.Fatal(err)
	}
}

// A server that reads uploads at about 2 MB/s (16 Mbps). Counting bytes as they
// enter the send buffer used to report many times that.
func TestUploadIsNotInflatedBySendBuffers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 32<<10)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				time.Sleep(time.Duration(n) * time.Second / (2 << 20)) // ~2 MB/s per connection
			}
			if err != nil {
				break
			}
		}
		w.Write([]byte("ok"))
	}))
	defer closeFast(srv)
	var total atomic.Int64
	r := transfer(context.Background(), srv.URL, true, 2, 4*time.Second, 0, &total, func(float64, float64) {})
	if r.err != nil {
		t.Fatal(r.err)
	}
	// two connections at ~16 Mbps each: about 32 Mbps
	if r.mbps < 15 || r.mbps > 50 {
		t.Fatalf("measured %.1f Mbps, expected about 32", r.mbps)
	}
}
