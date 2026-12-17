package main

import (
	"encoding/base64"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/luvariox/network-warden/internal/alert"
)

// ---------- secrets (DPAPI, tied to this Windows user) ----------

const dpapiPrefix = "dpapi:"

// protect encrypts a secret so only this Windows user on this PC can read it.
func protect(s string) string {
	if s == "" || strings.HasPrefix(s, dpapiPrefix) {
		return s
	}
	in := windows.DataBlob{Size: uint32(len(s)), Data: unsafe.SliceData([]byte(s))}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return s
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	b := unsafe.Slice(out.Data, out.Size)
	return dpapiPrefix + base64.StdEncoding.EncodeToString(b)
}

// unprotect decrypts a value made by protect (plain values pass through).
func unprotect(s string) string {
	if !strings.HasPrefix(s, dpapiPrefix) {
		return s
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, dpapiPrefix))
	if err != nil || len(raw) == 0 {
		return ""
	}
	in := windows.DataBlob{Size: uint32(len(raw)), Data: &raw[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return ""
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return string(unsafe.Slice(out.Data, out.Size))
}

// secretMask is what the dashboard shows instead of a stored secret.
const secretMask = "••••••••"

func protectChannels(chs []alert.Channel, old []alert.Channel) []alert.Channel {
	prev := map[string]alert.Channel{}
	for _, c := range old {
		prev[c.ID] = c
	}
	out := make([]alert.Channel, len(chs))
	for i, c := range chs {
		p := prev[c.ID]
		keep := func(v, old string) string {
			if v == secretMask {
				return old
			}
			return protect(v)
		}
		c.BotToken = keep(c.BotToken, p.BotToken)
		c.Token = keep(c.Token, p.Token)
		c.Password = keep(c.Password, p.Password)
		if c.Kind == "discord" || c.Kind == "webhook" {
			c.URL = keep(c.URL, p.URL)
		}
		out[i] = c
	}
	return out
}

func decryptChannels(chs []alert.Channel) []alert.Channel {
	out := make([]alert.Channel, len(chs))
	for i, c := range chs {
		c.BotToken, c.Token, c.Password, c.URL = unprotect(c.BotToken), unprotect(c.Token), unprotect(c.Password), unprotect(c.URL)
		out[i] = c
	}
	return out
}

func maskChannels(chs []alert.Channel) []alert.Channel {
	out := make([]alert.Channel, len(chs))
	for i, c := range chs {
		m := func(v string) string {
			if v == "" {
				return ""
			}
			return secretMask
		}
		c.BotToken, c.Token, c.Password = m(c.BotToken), m(c.Token), m(c.Password)
		if c.Kind == "discord" || c.Kind == "webhook" {
			c.URL = m(c.URL)
		}
		out[i] = c
	}
	return out
}

// ---------- routing ----------

func inQuietHours(start, end string, now time.Time) bool {
	ps, e1 := time.Parse("15:04", start)
	pe, e2 := time.Parse("15:04", end)
	if e1 != nil || e2 != nil {
		return false
	}
	m := now.Hour()*60 + now.Minute()
	s, en := ps.Hour()*60+ps.Minute(), pe.Hour()*60+pe.Minute()
	if s <= en {
		return m >= s && m < en
	}
	return m >= s || m < en
}

// maybeNotify sends a Windows notification and phone/chat alerts, honouring
// categories, quiet hours and the cooldown.
func (e *Engine) maybeNotify(key, cat, title, msg, level string) {
	e.mu.Lock()
	n := e.cfg.Notify
	if !n.Categories[cat] {
		e.mu.Unlock()
		return
	}
	if last, ok := e.lastNotified[key]; ok && time.Since(last) < time.Duration(n.CooldownMin)*time.Minute {
		e.mu.Unlock()
		return
	}
	e.lastNotified[key] = time.Now()
	netName := e.net.Name
	e.mu.Unlock()
	quiet := n.QuietHours && inQuietHours(n.QuietStart, n.QuietEnd, time.Now())
	if len([]rune(msg)) > 250 {
		msg = string([]rune(msg)[:247]) + "…"
	}
	if n.Enabled && !quiet {
		e.notify(title, msg, level)
	}
	if !quiet || level == "bad" && cat == "outage" {
		e.alerts.Post(alert.Message{Title: title, Body: msg, Level: level, Category: cat, Network: netName, At: time.Now()})
	}
}
