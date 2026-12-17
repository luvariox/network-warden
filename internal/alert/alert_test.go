package alert

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type memStore struct {
	mu   sync.Mutex
	next int64
	q    []Queued
}

func (m *memStore) Enqueue(ch string, msg Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	m.q = append(m.q, Queued{ID: m.next, ChannelID: ch, Msg: msg})
	return nil
}
func (m *memStore) Pending() ([]Queued, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Queued(nil), m.q...), nil
}
func (m *memStore) Done(id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, q := range m.q {
		if q.ID == id {
			m.q = append(m.q[:i], m.q[i+1:]...)
			break
		}
	}
	return nil
}
func (m *memStore) Failed(id int64, err string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.q {
		if m.q[i].ID == id {
			m.q[i].Tries++
		}
	}
	return nil
}
func (m *memStore) len() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.q) }

func TestWants(t *testing.T) {
	c := Channel{Enabled: true, Levels: []string{"bad"}, Cats: []string{"outage"}}
	if !c.Wants(Message{Level: "bad", Category: "outage"}) || c.Wants(Message{Level: "warn", Category: "outage"}) || c.Wants(Message{Level: "bad", Category: "apps"}) {
		t.Fatal("filtering")
	}
	if (Channel{}).Wants(Message{}) {
		t.Fatal("disabled channel")
	}
}

func TestValidate(t *testing.T) {
	if (Channel{Kind: "discord", URL: "https://evil.example/x"}).Validate() == nil {
		t.Fatal("discord URL must be a discord webhook")
	}
	if (Channel{Kind: "ntfy", Topic: "abc"}).Validate() != nil {
		t.Fatal("ntfy ok")
	}
}

func TestWebhookQueuedWhileOfflineThenDelivered(t *testing.T) {
	var mu sync.Mutex
	up := false
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !up {
			w.WriteHeader(503)
			return
		}
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		got = append(got, m)
	}))
	defer srv.Close()
	st := &memStore{}
	d := &Dispatcher{store: st, log: func(string) {}, kick: make(chan struct{}, 1), lastErr: map[string]string{}}
	d.SetChannels([]Channel{{ID: "w", Kind: "webhook", Name: "hook", Enabled: true, URL: srv.URL}})
	d.Post(Message{Title: "Internet down", Level: "bad", Category: "outage", At: time.Now().Add(-10 * time.Minute)})
	d.flush()
	if st.len() != 1 {
		t.Fatal("must stay queued while failing")
	}
	mu.Lock()
	up = true
	mu.Unlock()
	d.flush()
	if st.len() != 0 || len(got) != 1 || got[0]["title"] != "Internet down" {
		t.Fatalf("queue %d got %v", st.len(), got)
	}
}

func TestPermanentErrorDrops(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	st := &memStore{}
	d := &Dispatcher{store: st, log: func(string) {}, kick: make(chan struct{}, 1), lastErr: map[string]string{}}
	d.SetChannels([]Channel{{ID: "w", Kind: "webhook", Enabled: true, URL: srv.URL}})
	d.Post(Message{Title: "x", Level: "bad"})
	d.flush()
	if st.len() != 0 || d.LastErrors()["w"] == "" {
		t.Fatal("permanent errors must not retry forever")
	}
}

func TestNtfyHeaders(t *testing.T) {
	var title, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		title = r.Header.Get("Title")
		b, _ := io.ReadAll(r.Body)
		body = string(b)
	}))
	defer srv.Close()
	err := Send(t.Context(), Channel{Kind: "ntfy", Server: srv.URL, Topic: "t"}, Message{Title: "ISP → slow", Body: "details", Level: "warn"})
	if err != nil || title != "ISP -> slow" || !strings.Contains(body, "details") {
		t.Fatal(err, title, body)
	}
}

func TestNetworkErrorsHideSecrets(t *testing.T) {
	// nothing listens on port 1: the request fails with a network error
	err := post(context.Background(), "http://127.0.0.1:1/bot123456:SECRET-TOKEN/sendMessage", "application/json", []byte("{}"), nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "123456") {
		t.Fatalf("token leaked: %v", err)
	}
	err = post(context.Background(), "http://bad host/SECRET", "application/json", nil, nil)
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("token leaked: %v", err)
	}
}
