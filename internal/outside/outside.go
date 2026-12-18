// Package outside asks Globalping (https://globalping.io), a free public network
// of test probes around the world, to test a server from outside this network.
// It answers "is it me, or is the server down?". Only the server's name or
// address is sent; nothing about this PC or its network.
package outside

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Verdict is what the outside probes found.
type Verdict string

const (
	DownEverywhere Verdict = "down"      // no probe could reach it: the server's problem
	NameGone       Verdict = "gone"      // its name doesn't exist anywhere: the owner removed it
	CountryOnly    Verdict = "country"   // fails from your country, works abroad
	WorksElsewhere Verdict = "elsewhere" // works for others, including in your country
	Unknown        Verdict = "unknown"   // no usable answers
)

// Request describes the server to test, the same way Network Warden checks it.
type Request struct {
	Method  string // icmp | tcp | udp | dns | http
	Host    string // name or IP; the full URL for http
	Port    int
	Country string // two-letter code of this PC's country, to ask probes there too
}

// Probe is one outside test point's answer.
type Probe struct {
	Country string `json:"country"`
	City    string `json:"city,omitempty"`
	Network string `json:"network,omitempty"`
	ASN     int    `json:"asn,omitempty"`
	OK      bool   `json:"ok"`
	Detail  string `json:"detail,omitempty"`
}

// Result is the outcome of one outside check.
type Result struct {
	Verdict                Verdict `json:"verdict"`
	At                     int64   `json:"at"` // unix ms
	Probes                 []Probe `json:"probes"`
	InCountryOK, InCountry int     `json:"-"`
	AbroadOK, Abroad       int     `json:"-"`
}

// Client talks to the Globalping API.
type Client struct {
	BaseURL string // https://api.globalping.io/v1 unless testing
	HTTP    *http.Client
	Poll    time.Duration
}

// ErrBusy means Globalping asked us to slow down (hourly limit for anonymous use).
var ErrBusy = errors.New("the outside test service is busy; try again later")

func (c *Client) base() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return "https://api.globalping.io/v1"
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 20 * time.Second}
}

// Body builds the Globalping measurement for a request.
func Body(r Request) (map[string]any, error) {
	locs := []map[string]any{{"magic": "world", "limit": 3}}
	if cc := strings.ToUpper(strings.TrimSpace(r.Country)); len(cc) == 2 {
		locs = append([]map[string]any{{"country": cc, "limit": 2}}, locs...)
	}
	b := map[string]any{"locations": locs}
	switch r.Method {
	case "icmp", "udp": // UDP services can't be tested from outside; reachability is the next best thing
		b["type"], b["target"] = "ping", r.Host
		b["measurementOptions"] = map[string]any{"packets": 3}
	case "tcp":
		b["type"], b["target"] = "ping", r.Host
		b["measurementOptions"] = map[string]any{"packets": 3, "protocol": "TCP", "port": r.Port}
	case "dns":
		b["type"], b["target"] = "dns", "example.com"
		b["measurementOptions"] = map[string]any{"resolver": r.Host, "query": map[string]any{"type": "A"}}
	case "http":
		u, err := url.Parse(r.Host)
		if err != nil || u.Hostname() == "" {
			return nil, fmt.Errorf("not a web address: %q", r.Host)
		}
		proto := "HTTPS"
		if u.Scheme == "http" {
			proto = "HTTP"
		}
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		req := map[string]any{"method": "HEAD", "path": path}
		if u.RawQuery != "" {
			req["query"] = u.RawQuery
		}
		opts := map[string]any{"protocol": proto, "request": req}
		if p := u.Port(); p != "" {
			var port int
			fmt.Sscan(p, &port)
			opts["port"] = port
		}
		b["type"], b["target"] = "http", u.Hostname()
		b["measurementOptions"] = opts
	default:
		return nil, fmt.Errorf("can't test %q servers from outside", r.Method)
	}
	return b, nil
}

// Check runs one outside test and waits for its answers (up to about 30 seconds).
func (c *Client) Check(ctx context.Context, r Request) (Result, error) {
	body, err := Body(r)
	if err != nil {
		return Result{}, err
	}
	raw, _ := json.Marshal(body)
	var created struct {
		ID string `json:"id"`
	}
	if err := c.do(ctx, "POST", c.base()+"/measurements", raw, &created); err != nil {
		return Result{}, err
	}
	if created.ID == "" {
		return Result{}, errors.New("the outside test service gave no measurement id")
	}
	poll := c.Poll
	if poll == 0 {
		poll = 1500 * time.Millisecond
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		var m measurement
		if err := c.do(ctx, "GET", c.base()+"/measurements/"+url.PathEscape(created.ID), nil, &m); err != nil {
			return Result{}, err
		}
		if m.Status != "in-progress" || time.Now().After(deadline) {
			return Judge(r.Method, r.Country, m), nil
		}
		select {
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-time.After(poll):
		}
	}
}

func (c *Client) do(ctx context.Context, method, u string, body []byte, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "NetworkWarden/2.0 (+https://github.com/luvariox/network-warden)")
	resp, err := c.client().Do(req)
	if err != nil {
		return fmt.Errorf("couldn't reach the outside test service: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return ErrBusy
	}
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("outside test service replied %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

type measurement struct {
	Status  string `json:"status"`
	Results []struct {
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
	} `json:"results"`
}

// Judge turns Globalping's answers into a verdict.
func Judge(method, country string, m measurement) Result {
	res := Result{At: time.Now().UnixMilli(), Verdict: Unknown}
	cc := strings.ToUpper(country)
	gone := 0
	for _, x := range m.Results {
		p := Probe{Country: x.Probe.Country, City: x.Probe.City, Network: x.Probe.Network, ASN: x.Probe.ASN}
		rr := x.Result
		switch {
		case strings.Contains(rr.RawOutput, "ENOTFOUND") || strings.Contains(rr.RawOutput, "NXDOMAIN") && method != "dns":
			gone++
			p.Detail = "name not found"
		case rr.Status != "finished":
			p.Detail = "no answer"
		case method == "dns":
			p.OK = rr.StatusCode != nil && *rr.StatusCode == 0
			p.Detail = nonEmpty(rr.StatusCodeName, "no answer")
		case method == "http":
			p.OK = rr.StatusCode != nil && *rr.StatusCode > 0 && *rr.StatusCode < 500
			if rr.StatusCode != nil {
				p.Detail = fmt.Sprintf("HTTP %d", *rr.StatusCode)
			}
		default:
			if rr.Stats != nil && rr.Stats.Loss != nil {
				p.OK = *rr.Stats.Loss < 100
				p.Detail = fmt.Sprintf("%.0f%% loss", *rr.Stats.Loss)
				if p.OK && rr.Stats.Avg != nil {
					p.Detail += fmt.Sprintf(", %.0f ms", *rr.Stats.Avg)
				}
			} else {
				p.Detail = "no answer"
			}
		}
		res.Probes = append(res.Probes, p)
		in := cc != "" && strings.EqualFold(p.Country, cc)
		if in {
			res.InCountry++
		} else {
			res.Abroad++
		}
		if p.OK {
			if in {
				res.InCountryOK++
			} else {
				res.AbroadOK++
			}
		}
	}
	n := len(res.Probes)
	ok := res.InCountryOK + res.AbroadOK
	switch {
	case n == 0:
		res.Verdict = Unknown
	case gone == n:
		res.Verdict = NameGone
	case ok == 0:
		res.Verdict = DownEverywhere
	case res.InCountry > 0 && res.InCountryOK == 0 && res.AbroadOK > 0:
		res.Verdict = CountryOnly
	default:
		res.Verdict = WorksElsewhere
	}
	return res
}

// Explain gives the plain-language meaning of a verdict for a server that fails
// from this PC.
func Explain(r Result, countryName string) string {
	where := countryName
	if where == "" {
		where = "your country"
	}
	switch r.Verdict {
	case DownEverywhere:
		return "Down for everyone: none of the outside test points could reach it either. It's the server's problem, not your connection."
	case NameGone:
		return "Its name no longer exists anywhere. The owner probably removed this server; you can remove it too."
	case CountryOnly:
		return fmt.Sprintf("Works from abroad but not from %s: a national routing or exchange problem, or the server blocks %s.", where, where)
	case WorksElsewhere:
		if r.InCountryOK > 0 {
			return fmt.Sprintf("Works for others, including other networks in %s. The problem is on your side: your ISP, router or this PC.", where)
		}
		return "Works for others. The problem is probably on your side: your ISP, router or this PC."
	}
	return "The outside test points gave no clear answer."
}

func nonEmpty(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
