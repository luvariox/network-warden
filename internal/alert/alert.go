// Package alert delivers notifications to phones and chat apps: Telegram, Discord,
// ntfy, email (SMTP) and generic webhooks. Messages that can't be sent — usually
// because the internet is down, which is exactly when alerts matter — wait in a
// queue and go out as soon as the connection is back.
package alert

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Channel is one configured destination.
type Channel struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"` // telegram | discord | ntfy | email | webhook
	Name    string   `json:"name"`
	Enabled bool     `json:"enabled"`
	Levels  []string `json:"levels"`     // which severities: bad, warn, ok (recovered), info
	Cats    []string `json:"categories"` // outage, local, isp, regions, apps, devices, firewall, changes, speed, summary; empty = all

	// Telegram
	BotToken string `json:"botToken,omitempty"`
	ChatID   string `json:"chatId,omitempty"`
	// Discord / webhook
	URL string `json:"url,omitempty"`
	// ntfy
	Server string `json:"server,omitempty"` // default https://ntfy.sh
	Topic  string `json:"topic,omitempty"`
	Token  string `json:"token,omitempty"`
	// email
	SMTPHost string `json:"smtpHost,omitempty"`
	SMTPPort int    `json:"smtpPort,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"`
}

// Secret fields are encrypted at rest by the caller; these names are masked in the API.
var SecretFields = []string{"botToken", "token", "password", "url"}

// Message is one alert.
type Message struct {
	Title    string    `json:"title"`
	Body     string    `json:"body"`
	Level    string    `json:"level"` // bad | warn | ok | info
	Category string    `json:"category"`
	Network  string    `json:"network,omitempty"`
	At       time.Time `json:"at"`
}

// Wants reports whether a channel should receive m.
func (c Channel) Wants(m Message) bool {
	if !c.Enabled {
		return false
	}
	if len(c.Levels) > 0 && !contains(c.Levels, m.Level) {
		return false
	}
	if len(c.Cats) > 0 && !contains(c.Cats, m.Category) {
		return false
	}
	return true
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Validate checks a channel has what it needs, with a friendly message if not.
func (c Channel) Validate() error {
	switch c.Kind {
	case "telegram":
		if c.BotToken == "" || c.ChatID == "" {
			return errors.New("Telegram needs a bot token (from @BotFather) and your chat ID")
		}
	case "discord":
		if !strings.HasPrefix(c.URL, "https://discord.com/api/webhooks/") && !strings.HasPrefix(c.URL, "https://discordapp.com/api/webhooks/") {
			return errors.New("paste the Discord webhook URL (Server settings → Integrations → Webhooks)")
		}
	case "ntfy":
		if c.Topic == "" {
			return errors.New("ntfy needs a topic name — pick something hard to guess")
		}
	case "email":
		if c.SMTPHost == "" || c.To == "" {
			return errors.New("email needs an SMTP server and a recipient")
		}
	case "webhook":
		u, err := url.Parse(c.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("webhook needs a full http(s) URL")
		}
	default:
		return fmt.Errorf("unknown channel type %q", c.Kind)
	}
	return nil
}

var httpClient = &http.Client{Timeout: 15 * time.Second}

func icon(level string) string {
	switch level {
	case "bad":
		return "🔴"
	case "warn":
		return "🟠"
	case "ok":
		return "🟢"
	}
	return "ℹ️"
}

// Send delivers m on c.
func Send(ctx context.Context, c Channel, m Message) error {
	text := icon(m.Level) + " " + m.Title
	if m.Body != "" {
		text += "\n" + m.Body
	}
	foot := "Network Warden"
	if m.Network != "" {
		foot += " · " + m.Network
	}
	if !m.At.IsZero() && time.Since(m.At) > 2*time.Minute {
		foot += " · happened " + m.At.Format("Jan 2 15:04") + " (sent late: the connection was down)"
	}
	switch c.Kind {
	case "telegram":
		body, _ := json.Marshal(map[string]any{"chat_id": c.ChatID, "text": text + "\n\n" + foot, "disable_web_page_preview": true})
		return post(ctx, "https://api.telegram.org/bot"+c.BotToken+"/sendMessage", "application/json", body, nil)
	case "discord":
		color := map[string]int{"bad": 0xE5484D, "warn": 0xF5A524, "ok": 0x30A46C}[m.Level]
		if color == 0 {
			color = 0x5B8DEF
		}
		body, _ := json.Marshal(map[string]any{"username": "Network Warden", "embeds": []map[string]any{{
			"title": trim(m.Title, 250), "description": trim(m.Body, 3500), "color": color, "footer": map[string]string{"text": foot},
		}}})
		return post(ctx, c.URL, "application/json", body, nil)
	case "ntfy":
		server := strings.TrimSuffix(c.Server, "/")
		if server == "" {
			server = "https://ntfy.sh"
		}
		h := map[string]string{"Title": asciiHeader(m.Title), "Tags": map[string]string{"bad": "rotating_light", "warn": "warning", "ok": "white_check_mark"}[m.Level]}
		if m.Level == "bad" {
			h["Priority"] = "high"
		}
		if c.Token != "" {
			h["Authorization"] = "Bearer " + c.Token
		}
		return post(ctx, server+"/"+url.PathEscape(c.Topic), "text/plain; charset=utf-8", []byte(m.Body+"\n\n"+foot), h)
	case "webhook":
		body, _ := json.Marshal(map[string]any{"source": "network-warden", "title": m.Title, "body": m.Body, "level": m.Level, "category": m.Category, "network": m.Network, "time": m.At.UTC().Format(time.RFC3339)})
		return post(ctx, c.URL, "application/json", body, nil)
	case "email":
		return sendMail(c, "[Network Warden] "+m.Title, m.Body+"\n\n"+foot)
	}
	return fmt.Errorf("unknown channel type %q", c.Kind)
}

func asciiHeader(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r < 127 {
			b.WriteRune(r)
		} else if r == '→' {
			b.WriteString("->")
		}
	}
	return trim(b.String(), 200)
}

func trim(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

// PermanentError means retrying won't help (bad token, wrong URL).
type PermanentError struct{ Err error }

func (p PermanentError) Error() string { return p.Err.Error() }

// hideURL drops the address from network errors: Telegram bot tokens and
// Discord/ntfy/webhook keys are part of the URL and must not reach logs or the dashboard.
func hideURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s failed: %w", strings.ToLower(ue.Op), ue.Err)
	}
	return err
}

func post(ctx context.Context, u, ctype string, body []byte, headers map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, "POST", u, bytes.NewReader(body))
	if err != nil {
		return PermanentError{errors.New("invalid address")}
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", "NetworkWarden/2.0")
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return hideURL(err) // network error: retry later
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	switch {
	case resp.StatusCode < 300:
		return nil
	case resp.StatusCode == 429 || resp.StatusCode >= 500:
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return PermanentError{fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))}
}

func sendMail(c Channel, subject, body string) error {
	port := c.SMTPPort
	if port == 0 {
		port = 587
	}
	addr := net.JoinHostPort(c.SMTPHost, fmt.Sprint(port))
	from := c.From
	if from == "" {
		from = c.Username
	}
	to := strings.Split(c.To, ",")
	for i := range to {
		to[i] = strings.TrimSpace(to[i])
	}
	msg := "From: Network Warden <" + from + ">\r\nTo: " + strings.Join(to, ", ") + "\r\nSubject: " + subject +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + strings.ReplaceAll(body, "\n", "\r\n")
	var auth smtp.Auth
	if c.Username != "" {
		auth = smtp.PlainAuth("", c.Username, c.Password, c.SMTPHost)
	}
	if port == 465 { // implicit TLS
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", addr, &tls.Config{ServerName: c.SMTPHost})
		if err != nil {
			return err
		}
		cl, err := smtp.NewClient(conn, c.SMTPHost)
		if err != nil {
			return err
		}
		defer cl.Close()
		if auth != nil {
			if err := cl.Auth(auth); err != nil {
				return PermanentError{err}
			}
		}
		if err := cl.Mail(from); err != nil {
			return err
		}
		for _, t := range to {
			if err := cl.Rcpt(t); err != nil {
				return PermanentError{err}
			}
		}
		w, err := cl.Data()
		if err != nil {
			return err
		}
		w.Write([]byte(msg))
		if err := w.Close(); err != nil {
			return err
		}
		return cl.Quit()
	}
	return smtp.SendMail(addr, auth, from, to, []byte(msg)) // STARTTLS when offered
}

// ---------- dispatcher with outbox ----------

// Store persists undelivered messages (implemented with the SQLite outbox table).
type Store interface {
	Enqueue(channelID string, m Message) error
	Pending() ([]Queued, error)
	Done(id int64) error
	Failed(id int64, err string) error
}

// Queued is a waiting message.
type Queued struct {
	ID        int64
	ChannelID string
	Msg       Message
	Tries     int
}

// Dispatcher sends messages to all channels that want them, queueing on failure.
type Dispatcher struct {
	mu       sync.Mutex
	channels []Channel
	store    Store
	log      func(string)
	kick     chan struct{}
	lastErr  map[string]string
}

// NewDispatcher starts the retry loop.
func NewDispatcher(st Store, logf func(string)) *Dispatcher {
	d := &Dispatcher{store: st, log: logf, kick: make(chan struct{}, 1), lastErr: map[string]string{}}
	if d.log == nil {
		d.log = func(string) {}
	}
	go d.loop()
	return d
}

// SetChannels replaces the channel list.
func (d *Dispatcher) SetChannels(c []Channel) {
	d.mu.Lock()
	d.channels = append([]Channel(nil), c...)
	d.mu.Unlock()
}

// LastErrors returns the most recent delivery error per channel.
func (d *Dispatcher) LastErrors() map[string]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := map[string]string{}
	for k, v := range d.lastErr {
		out[k] = v
	}
	return out
}

// Post queues m for every interested channel and tries to send right away.
func (d *Dispatcher) Post(m Message) {
	if m.At.IsZero() {
		m.At = time.Now()
	}
	d.mu.Lock()
	chs := append([]Channel(nil), d.channels...)
	d.mu.Unlock()
	n := 0
	for _, c := range chs {
		if c.Wants(m) {
			if err := d.store.Enqueue(c.ID, m); err != nil {
				d.log("alert queue: " + err.Error())
			}
			n++
		}
	}
	if n > 0 {
		d.Kick()
	}
}

// Kick triggers a delivery attempt (call when the internet comes back).
func (d *Dispatcher) Kick() {
	select {
	case d.kick <- struct{}{}:
	default:
	}
}

// Test sends a test message directly, returning any error.
func (d *Dispatcher) Test(c Channel) error {
	if err := c.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return Send(ctx, c, Message{Title: "Test alert from Network Warden", Body: "If you can read this, alerts to " + c.Name + " work.", Level: "info", Category: "test", At: time.Now()})
}

func (d *Dispatcher) loop() {
	tk := time.NewTicker(30 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-d.kick:
		case <-tk.C:
		}
		d.flush()
	}
}

func (d *Dispatcher) flush() {
	q, err := d.store.Pending()
	if err != nil || len(q) == 0 {
		return
	}
	d.mu.Lock()
	byID := map[string]Channel{}
	for _, c := range d.channels {
		byID[c.ID] = c
	}
	d.mu.Unlock()
	for _, item := range q {
		c, ok := byID[item.ChannelID]
		if !ok || !c.Enabled {
			d.store.Done(item.ID)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := Send(ctx, c, item.Msg)
		cancel()
		d.mu.Lock()
		if err == nil {
			delete(d.lastErr, c.ID)
		} else {
			d.lastErr[c.ID] = err.Error()
		}
		d.mu.Unlock()
		var pe PermanentError
		switch {
		case err == nil:
			d.store.Done(item.ID)
		case errors.As(err, &pe) || item.Tries >= 50:
			d.log(fmt.Sprintf("alert to %s dropped: %v", c.Name, err))
			d.store.Done(item.ID)
		default:
			d.store.Failed(item.ID, err.Error())
			return // probably offline: stop and wait for the next kick
		}
	}
}
