package outside

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func f(v float64) *float64 { return &v }
func i(v int) *int         { return &v }

// build a fake Globalping measurement from (country, ok) pairs
func meas(method string, probes ...any) measurement {
	var m measurement
	m.Status = "finished"
	for k := 0; k < len(probes); k += 2 {
		cc, ok := probes[k].(string), probes[k+1].(bool)
		var x struct {
			Probe struct {
				Country string `json:"country"`
				City    string `json:"city"`
				Network string `json:"network"`
				ASN     int    `json:"asn"`
			} `json:"probe"`
			Result struct {
				Status         string `json:"status"`
				StatusCode     *int   `json:"statusCode"`
				StatusCodeName string `json:"statusCodeName"`
				RawOutput      string `json:"rawOutput"`
				Stats          *struct {
					Loss *float64 `json:"loss"`
					Avg  *float64 `json:"avg"`
				} `json:"stats"`
			} `json:"result"`
		}
		x.Probe.Country = cc
		x.Result.Status = "finished"
		switch method {
		case "http":
			if ok {
				x.Result.StatusCode = i(403) // a reply, even a refusal, proves it's reachable
			}
		case "dns":
			if ok {
				x.Result.StatusCode = i(0)
			} else {
				x.Result.Status = "failed"
			}
		default:
			loss := 100.0
			if ok {
				loss = 0
			}
			x.Result.Stats = &struct {
				Loss *float64 `json:"loss"`
				Avg  *float64 `json:"avg"`
			}{Loss: f(loss), Avg: f(40)}
		}
		m.Results = append(m.Results, x)
	}
	return m
}

func TestJudge(t *testing.T) {
	cases := []struct {
		name   string
		method string
		m      measurement
		want   Verdict
	}{
		{"down for everyone", "icmp", meas("icmp", "BD", false, "BD", false, "DE", false, "US", false), DownEverywhere},
		{"only from your country", "tcp", meas("tcp", "BD", false, "BD", false, "DE", true, "FI", true), CountryOnly},
		{"works for others in your country too", "icmp", meas("icmp", "BD", true, "BD", true, "DE", true), WorksElsewhere},
		{"works abroad, no probes in country", "icmp", meas("icmp", "DE", true, "US", true), WorksElsewhere},
		{"http refusal still counts as reachable", "http", meas("http", "BD", true, "DE", true), WorksElsewhere},
		{"dns resolver dead everywhere", "dns", meas("dns", "BD", false, "DE", false), DownEverywhere},
		{"no answers", "icmp", measurement{Status: "finished"}, Unknown},
	}
	for _, c := range cases {
		if got := Judge(c.method, "bd", c.m).Verdict; got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
	// the name doesn't exist anywhere
	m := meas("icmp", "DE", false, "US", false)
	for k := range m.Results {
		m.Results[k].Result.Status = "failed"
		m.Results[k].Result.Stats = nil
		m.Results[k].Result.RawOutput = "queryA ENOTFOUND speedtest-sgp1.digitalocean.com"
	}
	if got := Judge("icmp", "BD", m).Verdict; got != NameGone {
		t.Error("ENOTFOUND everywhere:", got)
	}
}

func TestBody(t *testing.T) {
	b, err := Body(Request{Method: "tcp", Host: "example.com", Port: 443, Country: "bd"})
	if err != nil {
		t.Fatal(err)
	}
	js, _ := json.Marshal(b)
	for _, want := range []string{`"type":"ping"`, `"protocol":"TCP"`, `"port":443`, `"country":"BD"`, `"magic":"world"`} {
		if !strings.Contains(string(js), want) {
			t.Errorf("tcp body lacks %s: %s", want, js)
		}
	}
	b, _ = Body(Request{Method: "http", Host: "https://www.google.com/generate_204?x=1"})
	js, _ = json.Marshal(b)
	for _, want := range []string{`"type":"http"`, `"target":"www.google.com"`, `"path":"/generate_204"`, `"query":"x=1"`, `"method":"HEAD"`} {
		if !strings.Contains(string(js), want) {
			t.Errorf("http body lacks %s: %s", want, js)
		}
	}
	b, _ = Body(Request{Method: "dns", Host: "208.67.222.222"})
	js, _ = json.Marshal(b)
	if !strings.Contains(string(js), `"resolver":"208.67.222.222"`) || strings.Contains(string(js), `"country"`) {
		t.Error("dns body:", string(js))
	}
	if _, err := Body(Request{Method: "carrier-pigeon"}); err == nil {
		t.Error("unknown method accepted")
	}
}

func TestCheckAgainstFakeService(t *testing.T) {
	polls := 0
	var sent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/measurements":
			b, _ := io.ReadAll(r.Body)
			sent = string(b)
			w.WriteHeader(202)
			w.Write([]byte(`{"id":"abc123","probesCount":4}`))
		case r.Method == "GET" && r.URL.Path == "/v1/measurements/abc123":
			polls++
			m := meas("icmp", "BD", false, "BD", false, "DE", true, "FI", true)
			if polls < 2 {
				m.Status = "in-progress"
			}
			json.NewEncoder(w).Encode(m)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL + "/v1", Poll: 10 * time.Millisecond}
	res, err := c.Check(context.Background(), Request{Method: "icmp", Host: "ookla.example.net", Country: "BD"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != CountryOnly || res.InCountry != 2 || res.AbroadOK != 2 || polls < 2 {
		t.Fatalf("%+v polls=%d", res, polls)
	}
	// only the server's name goes out
	if !strings.Contains(sent, "ookla.example.net") || strings.Contains(sent, "192.168.") {
		t.Fatal(sent)
	}
	if !strings.Contains(Explain(res, "Bangladesh"), "not from Bangladesh") {
		t.Error(Explain(res, "Bangladesh"))
	}
}

func TestBusyService(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) }))
	defer srv.Close()
	_, err := (&Client{BaseURL: srv.URL}).Check(context.Background(), Request{Method: "icmp", Host: "x.example"})
	if err != ErrBusy {
		t.Fatal(err)
	}
}
