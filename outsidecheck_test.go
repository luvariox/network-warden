package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/luvariox/network-warden/internal/outside"
)

// one group with three servers: two fine, one failing
func outsideSetup(t *testing.T) (*Engine, *TargetState, Group) {
	e := newTestEngine(t)
	e.mu.Lock()
	defer e.mu.Unlock()
	g := Group{ID: "eu", Name: "Europe", Enabled: true}
	now := time.Now()
	var failing *TargetState
	for i, id := range []string{"a", "b", "c"} {
		ts := &TargetState{T: Target{ID: id, Name: "Server " + id, Group: "eu", Method: "icmp", Host: id + ".example", Enabled: true}}
		for k := 0; k < 10; k++ {
			v := float32(30)
			if i == 2 {
				v = -1
			}
			ts.raw = append(ts.raw, Sample{T: now.Add(time.Duration(k-10) * time.Second).UnixMilli(), V: v})
		}
		e.targets[id] = ts
		e.order = append(e.order, id)
		e.computeStatsLocked(ts, now)
		if i == 2 {
			failing = ts
		}
	}
	return e, failing, g
}

func TestRemovedServerDoesNotBlameNetwork(t *testing.T) {
	e, ts, g := outsideSetup(t)
	e.mu.Lock()
	if ts.status != "down" || e.layerLocked(g).Count != 3 {
		t.Fatal("setup:", ts.status)
	}
	ts.out.nxCount = nameGoneAfter
	e.computeStatsLocked(ts, time.Now())
	l := e.layerLocked(g)
	e.mu.Unlock()
	if ts.status != "gone" || l.Count != 2 || l.Level != "ok" {
		t.Fatalf("status %s, layer %+v", ts.status, l)
	}
	// it resolves again: back to normal
	e.noteLookup(ts, false, true)
	e.mu.Lock()
	e.computeStatsLocked(ts, time.Now())
	e.mu.Unlock()
	if ts.status == "gone" {
		t.Fatal("still gone after resolving")
	}
}

func TestOutsideCheckEndpoint(t *testing.T) {
	var asked string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			asked, _ = b["target"].(string)
			w.WriteHeader(202)
			w.Write([]byte(`{"id":"m1"}`))
			return
		}
		w.Write([]byte(`{"status":"finished","results":[
			{"probe":{"country":"BD"},"result":{"status":"finished","stats":{"loss":100}}},
			{"probe":{"country":"DE"},"result":{"status":"finished","stats":{"loss":100}}},
			{"probe":{"country":"US"},"result":{"status":"finished","stats":{"loss":100}}}]}`))
	}))
	defer fake.Close()
	old := outsideClient
	outsideClient = &outside.Client{BaseURL: fake.URL, Poll: 5 * time.Millisecond}
	defer func() { outsideClient = old }()

	e, ts, g := outsideSetup(t)
	e.mu.Lock()
	e.net.Country, e.net.CountryNm = "BD", "Bangladesh"
	e.mu.Unlock()
	h := e.Handler(8642)
	call := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://127.0.0.1:8642/api/servers/outside", bytes.NewReader([]byte(`{"id":"c"}`)))
		r.RemoteAddr, r.Host = simBrowser, "127.0.0.1:8642"
		r.Header.Set(csrfHeader, "1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := call()
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"verdict":"down"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if asked != "c.example" {
		t.Fatal("sent", asked)
	}
	// down for everyone: the server no longer counts against the network
	e.mu.Lock()
	l := e.layerLocked(g)
	e.mu.Unlock()
	if l.Count != 2 || l.Level != "ok" {
		t.Fatalf("layer %+v", l)
	}
	// a timeline entry explains it
	found := false
	for _, ev := range e.events.Recent(10) {
		if strings.HasPrefix(ev.Title, "Checked from outside") && strings.Contains(ev.Detail, "Down for everyone") {
			found = true
		}
	}
	if !found {
		t.Fatal("no timeline entry")
	}
	// pressing again within a minute is refused politely
	if w := call(); w.Code != 429 {
		t.Fatal("second press:", w.Code)
	}
	// recovery forgets the verdict
	e.mu.Lock()
	ts.raw = nil
	for k := 0; k < 10; k++ {
		ts.raw = append(ts.raw, Sample{T: time.Now().Add(time.Duration(k-10) * time.Second).UnixMilli(), V: 25})
	}
	e.computeStatsLocked(ts, time.Now())
	gone := ts.out.result == nil && ts.out.failingSince.IsZero()
	e.mu.Unlock()
	if !gone {
		t.Fatal("recovered server kept its outside verdict")
	}
}

func TestAutoOutsideChecksWaitAndBudget(t *testing.T) {
	e, ts, _ := outsideSetup(t)
	calls := 0
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			calls++
			w.WriteHeader(202)
			w.Write([]byte(`{"id":"m"}`))
			return
		}
		w.Write([]byte(`{"status":"finished","results":[{"probe":{"country":"DE"},"result":{"status":"finished","stats":{"loss":0,"avg":20}}}]}`))
	}))
	defer fake.Close()
	old := outsideClient
	outsideClient = &outside.Client{BaseURL: fake.URL, Poll: 5 * time.Millisecond}
	defer func() { outsideClient = old }()
	outsideBudget.Lock()
	outsideBudget.day, outsideBudget.n = "", 0
	outsideBudget.Unlock()

	e.autoOutsideChecks() // failing for seconds only: wait
	time.Sleep(50 * time.Millisecond)
	if calls != 0 {
		t.Fatal("checked too early")
	}
	e.mu.Lock()
	ts.out.failingSince = time.Now().Add(-20 * time.Minute)
	e.mu.Unlock()
	e.autoOutsideChecks()
	deadline := time.Now().Add(3 * time.Second)
	for {
		e.mu.RLock()
		done := ts.out.result != nil
		e.mu.RUnlock()
		if done || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if calls != 1 || ts.out.result.Verdict != outside.WorksElsewhere {
		t.Fatal("calls", calls, ts.out.result)
	}
	e.autoOutsideChecks() // checked recently: not again
	time.Sleep(50 * time.Millisecond)
	if calls != 1 {
		t.Fatal("rechecked within 6 hours")
	}
	outsideBudget.Lock()
	outsideBudget.n = outsideDailyAuto
	outsideBudget.Unlock()
	e.mu.Lock()
	ts.out.result = nil
	e.mu.Unlock()
	e.autoOutsideChecks() // daily budget used up
	time.Sleep(50 * time.Millisecond)
	if calls != 1 {
		t.Fatal("went over the daily budget")
	}
}
