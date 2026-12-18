package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luvariox/network-warden/internal/alert"
	"github.com/luvariox/network-warden/internal/store"
	"github.com/luvariox/network-warden/internal/win"
)

//go:embed all:web/dist
var webFS embed.FS

const csrfHeader = "X-Network-Warden"

type server struct {
	e        *Engine
	port     int
	mu       sync.Mutex
	sessions map[string]time.Time
	fails    map[string][]time.Time // recent wrong passwords per client address (slows down guessing)
	loginMu  sync.Mutex             // one password check at a time
}

// loginWait says how long to refuse sign-in after repeated wrong passwords:
// 5 free attempts per 15 minutes, then 30 s, 1 min, 2 min ... up to 15 min.
func loginWait(fails []time.Time, now time.Time) time.Duration {
	var recent []time.Time
	for _, t := range fails {
		if now.Sub(t) < 15*time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) < 5 {
		return 0
	}
	d := 30 * time.Second << min(len(recent)-5, 5)
	if d > 15*time.Minute {
		d = 15 * time.Minute
	}
	if w := recent[len(recent)-1].Add(d).Sub(now); w > 0 {
		return w
	}
	return 0
}

func writeJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		// never send an empty 200: say what went wrong
		log.Printf("json: %v", err)
		jsonErr(w, 500, "internal error: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(append(b, '\n'))
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(v); err != nil {
		jsonErr(w, 400, "Invalid request: "+err.Error())
		return false
	}
	return true
}

const pbkdf2Iter = 310000

// hashPassword uses PBKDF2-SHA256 with a random salt, so a copied settings file
// doesn't make the password easy to recover.
func hashPassword(pw string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	k, _ := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iter, 32)
	return fmt.Sprintf("pbkdf2$%d$%s$%s", pbkdf2Iter, hex.EncodeToString(salt), hex.EncodeToString(k))
}

func checkPassword(stored, pw string) bool {
	if rest, ok := strings.CutPrefix(stored, "pbkdf2$"); ok {
		parts := strings.Split(rest, "$")
		if len(parts) != 3 {
			return false
		}
		iter, err := strconv.Atoi(parts[0])
		salt, err2 := hex.DecodeString(parts[1])
		want, err3 := hex.DecodeString(parts[2])
		if err != nil || err2 != nil || err3 != nil || iter < 1000 || iter > 10000000 || len(want) == 0 {
			return false
		}
		k, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
		return err == nil && subtle.ConstantTimeCompare(k, want) == 1
	}
	// older salted SHA-256 format (upgraded at the next successful sign-in)
	s, h, ok := strings.Cut(stored, ":")
	if !ok {
		return false
	}
	salt, err := hex.DecodeString(s)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(append(salt, []byte(pw)...))
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(h)) == 1
}

func (s *server) authed(r *http.Request) bool {
	cfg := s.e.Config()
	if !cfg.Dashboard.RequirePassword || cfg.Dashboard.PasswordHash == "" {
		return true
	}
	c, err := r.Cookie("nw_session")
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[c.Value]
	return ok && time.Now().Before(exp)
}

// peerAllowed: connections from this PC must come from a program running as the
// same Windows user (other accounts on a shared PC can reach 127.0.0.1 too).
// LAN clients are covered by the password, which LAN access requires.
func (s *server) peerAllowed(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return localPeerIsMe(remoteAddr, s.port)
	}
	// other computers only with LAN access on, and only from the local network,
	// never the internet (e.g. over IPv6)
	return s.e.Config().Dashboard.AllowLAN && (ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

// localPeerIsMe is a variable so tests can simulate a browser connection.
var localPeerIsMe = win.LocalPeerIsMe

// clientKey groups sign-in attempts: this PC is one client, others by address.
func clientKey(remoteAddr string) string {
	host, _, _ := net.SplitHostPort(remoteAddr)
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return "local"
	}
	return host
}

func (s *server) hostAllowed(host string) bool {
	h, p, err := net.SplitHostPort(host)
	if err != nil || p != strconv.Itoa(s.port) {
		return false
	}
	if h == "127.0.0.1" || h == "localhost" || h == "[::1]" || h == "::1" {
		return true
	}
	cfg := s.e.Config()
	if !cfg.Dashboard.AllowLAN {
		return false
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast()) // LAN IP literal only: blocks DNS rebinding
}

// Handler builds the HTTP handler for the dashboard and its API.
func (e *Engine) Handler(port int) http.Handler {
	s := &server{e: e, port: port, sessions: map[string]time.Time{}}
	mux := http.NewServeMux()
	guard := func(h http.HandlerFunc, needAuth bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !s.hostAllowed(r.Host) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if !s.peerAllowed(r.RemoteAddr) {
				jsonErr(w, http.StatusForbidden, "This dashboard belongs to another Windows account on this PC.")
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get(csrfHeader) != "1" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Frame-Options", "DENY")
			if needAuth && !s.authed(r) {
				jsonErr(w, 401, "sign in required")
				return
			}
			h(w, r)
		}
	}
	api := func(path string, h http.HandlerFunc) { mux.HandleFunc(path, guard(h, true)) }
	post := func(path string, h http.HandlerFunc) {
		mux.HandleFunc(path, guard(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				jsonErr(w, 405, "POST required")
				return
			}
			h(w, r)
		}, true))
	}

	// static app
	dist, _ := fs.Sub(webFS, "web/dist")
	files := http.FileServer(http.FS(dist))
	mux.HandleFunc("/", guard(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" || !strings.Contains(p, ".") {
			b, err := fs.ReadFile(dist, "index.html")
			if err != nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				io.WriteString(w, "<h1>Network Warden</h1><p>The dashboard wasn't built into this copy. Run <code>npm run build</code> in web/ and rebuild.</p>")
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(b)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		files.ServeHTTP(w, r)
	}, false))

	// auth
	mux.HandleFunc("/api/login", guard(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Password string }
		if !readJSON(w, r, &in) {
			return
		}
		s.loginMu.Lock()
		defer s.loginMu.Unlock()
		client := clientKey(r.RemoteAddr)
		s.mu.Lock()
		wait := loginWait(s.fails[client], time.Now())
		if all := s.fails["*lan"]; client != "local" && len(all) >= 20 { // many addresses guessing together
			wait = max(wait, loginWait(all[len(all)-5:], time.Now()))
		}
		s.mu.Unlock()
		if wait > 0 {
			jsonErr(w, http.StatusTooManyRequests, fmt.Sprintf("Too many wrong passwords. Try again in %s.", humanDur(wait.Round(time.Second))))
			return
		}
		cfg := e.Config()
		if cfg.Dashboard.PasswordHash == "" || !checkPassword(cfg.Dashboard.PasswordHash, in.Password) {
			time.Sleep(time.Second)
			s.mu.Lock()
			if s.fails == nil || len(s.fails) > 1000 {
				s.fails = map[string][]time.Time{}
			}
			keys := []string{client}
			if client != "local" {
				keys = append(keys, "*lan")
			}
			for _, k := range keys {
				f := append(s.fails[k], time.Now())
				if len(f) > 50 {
					f = f[len(f)-50:]
				}
				s.fails[k] = f
			}
			s.mu.Unlock()
			e.addEvent(store.Event{Level: "warn", Kind: "security", Layer: "security", Key: "login", Title: "Wrong dashboard password", Detail: "From " + r.RemoteAddr})
			jsonErr(w, 401, "Wrong password")
			return
		}
		if !strings.HasPrefix(cfg.Dashboard.PasswordHash, "pbkdf2$") { // upgrade the old format
			c := cfg.clone()
			c.Dashboard.PasswordHash = hashPassword(in.Password)
			e.ApplyConfig(c, true)
		}
		tok := make([]byte, 32)
		rand.Read(tok)
		id := hex.EncodeToString(tok)
		now := time.Now()
		s.mu.Lock()
		delete(s.fails, client)
		for k, exp := range s.sessions {
			if now.After(exp) {
				delete(s.sessions, k)
			}
		}
		s.sessions[id] = now.Add(30 * 24 * time.Hour)
		s.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "nw_session", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 30 * 86400})
		writeJSON(w, map[string]bool{"ok": true})
	}, false))
	mux.HandleFunc("/api/auth", guard(func(w http.ResponseWriter, r *http.Request) {
		cfg := e.Config()
		writeJSON(w, map[string]bool{"required": cfg.Dashboard.RequirePassword && cfg.Dashboard.PasswordHash != "", "ok": s.authed(r)})
	}, false))
	post("/api/logout", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("nw_session"); err == nil {
			s.mu.Lock()
			delete(s.sessions, c.Value)
			s.mu.Unlock()
		}
		writeJSON(w, map[string]bool{"ok": true})
	})

	// state & settings
	api("/api/state", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, e.State(r.URL.Query().Get("spark") != "0")) })
	api("/api/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			c := &Config{}
			if !readJSON(w, r, c) {
				return
			}
			old := e.Config()
			c.Notify.Channels = protectChannels(c.Notify.Channels, old.Notify.Channels)
			c.Dashboard.PasswordHash = old.Dashboard.PasswordHash
			for k, n := range c.Networks {
				if n.Router.Password == secretMask {
					n.Router.Password = old.Networks[k].Router.Password
				} else {
					n.Router.Password = protect(n.Router.Password)
				}
				c.Networks[k] = n
			}
			if err := e.ApplyConfig(c, false); err != nil {
				jsonErr(w, 400, err.Error())
				return
			}
		}
		c := e.Config()
		c.Notify.Channels = maskChannels(c.Notify.Channels)
		c.Dashboard.PasswordHash = ""
		for k, n := range c.Networks {
			if n.Router.Password != "" {
				n.Router.Password = secretMask
			}
			c.Networks[k] = n
		}
		writeJSON(w, c)
	})
	api("/api/defaults", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, defaultConfig()) })
	api("/api/presets", func(w http.ResponseWriter, r *http.Request) {
		cur := e.Config()
		auto := e.autoTargetCounts()
		type pv struct {
			Preset
			MBPerHour float64 `json:"mbPerHour"`
			Targets   int     `json:"targets"`
			Apps      int     `json:"apps"`
		}
		var out []pv
		for _, p := range Presets {
			c := cur.clone()
			applyPreset(c, p.ID)
			n, a := 0, 0
			for _, t := range c.Targets {
				if t.Enabled {
					n++
				}
			}
			for _, on := range c.Apps {
				if on {
					a++
				}
			}
			out = append(out, pv{p, round1(EstimateMBPerHour(c, auto)), n, a})
		}
		writeJSON(w, map[string]any{"presets": out, "current": cur.Preset, "currentMBPerHour": round1(EstimateMBPerHour(cur, auto))})
	})
	post("/api/preset", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ ID string }
		if !readJSON(w, r, &in) {
			return
		}
		c := e.Config()
		if err := applyPreset(c, in.ID); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		if err := e.ApplyConfig(c, true); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		e.addEvent(store.Event{Level: "info", Kind: "config", Title: "Monitoring preset: " + presetByID(in.ID).Name})
		writeJSON(w, map[string]bool{"ok": true})
	})
	post("/api/password", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Password string
			Enable   bool
		}
		if !readJSON(w, r, &in) {
			return
		}
		c := e.Config()
		if in.Enable {
			if len(in.Password) < 6 {
				jsonErr(w, 400, "Use at least 6 characters")
				return
			}
			c.Dashboard.RequirePassword, c.Dashboard.PasswordHash = true, hashPassword(in.Password)
		} else {
			c.Dashboard.RequirePassword, c.Dashboard.PasswordHash, c.Dashboard.AllowLAN = false, "", false
		}
		if err := e.ApplyConfig(c, true); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	api("/api/catalogue", func(w http.ResponseWriter, r *http.Request) {
		groups, targets := catalogue()
		writeJSON(w, map[string]any{"groups": groups, "targets": targets, "apps": appCatalogue(), "alertCategories": AlertCategories, "countries": countryList()})
	})
	post("/api/target/hide", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ ID string }
		if !readJSON(w, r, &in) {
			return
		}
		c := e.Config()
		c.HiddenAuto = append(c.HiddenAuto, in.ID)
		out := c.Targets[:0]
		for _, t := range c.Targets {
			if t.ID != in.ID {
				out = append(out, t)
			}
		}
		c.Targets = out
		if err := e.ApplyConfig(c, true); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	post("/api/target/pin", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ ID string }
		if !readJSON(w, r, &in) {
			return
		}
		e.mu.RLock()
		ts := e.targets[in.ID]
		var t Target
		if ts != nil {
			t = ts.T
		}
		e.mu.RUnlock()
		if ts == nil || !t.Auto {
			jsonErr(w, 404, "not an automatic target")
			return
		}
		c := e.Config()
		t.Pinned, t.Auto = true, false
		c.Targets = append(c.Targets, t)
		if err := e.ApplyConfig(c, true); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	post("/api/pause", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Paused bool }
		if !readJSON(w, r, &in) {
			return
		}
		e.SetPaused(in.Paused)
		writeJSON(w, map[string]bool{"ok": true})
	})
	post("/api/run", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Check string }
		if !readJSON(w, r, &in) {
			return
		}
		e.runNow(in.Check)
		writeJSON(w, map[string]bool{"ok": true})
	})
	post("/api/boost", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.boostUntil = time.Now().Add(15 * time.Minute)
		e.mu.Unlock()
		writeJSON(w, map[string]bool{"ok": true})
	})
	post("/api/open", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ What string }
		if !readJSON(w, r, &in) {
			return
		}
		switch in.What {
		case "location":
			win.OpenURL("ms-settings:privacy-location")
		case "data":
			win.OpenURL(e.dataDir)
		case "metered":
			win.OpenURL("ms-settings:network-status")
		default:
			jsonErr(w, 400, "unknown")
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})

	// speed
	post("/api/speed/start", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Mode string }
		if !readJSON(w, r, &in) {
			return
		}
		if err := e.speed.Start("manual", in.Mode); err != nil {
			jsonErr(w, 409, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	post("/api/speed/stop", func(w http.ResponseWriter, r *http.Request) {
		e.speed.Stop()
		writeJSON(w, map[string]bool{"ok": true})
	})
	api("/api/speed/history", func(w http.ResponseWriter, r *http.Request) {
		from, to := rangeParams(r, 90*24*time.Hour)
		raw, err := e.store.SpeedTests(from, to, 500)
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		writeJSON(w, raw)
	})

	// traces
	post("/api/trace", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ ID string }
		if !readJSON(w, r, &in) {
			return
		}
		res := e.traceTarget(in.ID, "manual")
		if res == nil {
			jsonErr(w, 409, "Couldn't trace (busy, unknown target or not resolvable)")
			return
		}
		writeJSON(w, res)
	})
	api("/api/traces", func(w http.ResponseWriter, r *http.Request) {
		from, to := rangeParams(r, 7*24*time.Hour)
		raw, err := e.store.Traces(r.URL.Query().Get("target"), from, to, intParam(r, "limit", 50))
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		writeJSON(w, raw)
	})
	api("/api/mtr", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, e.MTRSnapshots()) })

	// events & notes
	api("/api/events", func(w http.ResponseWriter, r *http.Request) {
		f := eventFilter(r)
		evs, err := e.store.Events(f)
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		writeJSON(w, evs)
	})
	api("/api/notes", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			var n store.Note
			if !readJSON(w, r, &n) {
				return
			}
			n.Text = strings.TrimSpace(n.Text)
			if n.Text == "" || len(n.Text) > 2000 {
				jsonErr(w, 400, "Note must be 1–2000 characters")
				return
			}
			if n.Network == "" {
				n.Network = e.netKey()
			}
			saved, err := e.store.AddNote(n)
			if err != nil {
				jsonErr(w, 500, err.Error())
				return
			}
			writeJSON(w, saved)
		case http.MethodDelete:
			if err := e.store.DeleteNote(int64(intParam(r, "id", 0))); err != nil {
				jsonErr(w, 500, err.Error())
				return
			}
			writeJSON(w, map[string]bool{"ok": true})
		default:
			from, to := rangeParams(r, 30*24*time.Hour)
			ns, err := e.store.Notes(from, to)
			if err != nil {
				jsonErr(w, 500, err.Error())
				return
			}
			writeJSON(w, ns)
		}
	})

	// history
	api("/api/history", func(w http.ResponseWriter, r *http.Request) {
		from, to := rangeParams(r, 24*time.Hour)
		ids := splitParam(r, "ids")
		writeJSON(w, e.History(ids, from, to, r.URL.Query().Get("network"), r.URL.Query().Get("res")))
	})
	api("/api/heatmap", func(w http.ResponseWriter, r *http.Request) {
		from, to := rangeParams(r, 28*24*time.Hour)
		writeJSON(w, e.Heatmap(splitParam(r, "ids"), from, to, r.URL.Query().Get("network")))
	})
	api("/api/summary", func(w http.ResponseWriter, r *http.Request) {
		o := reportOptions(r)
		writeJSON(w, e.BuildSummary(o.From, o.To, o))
	})
	api("/api/report", func(w http.ResponseWriter, r *http.Request) {
		o := reportOptions(r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", `attachment; filename="network-report-`+time.Now().Format("2006-01-02")+`.html"`)
		}
		if err := e.WriteReport(w, o); err != nil {
			fmt.Fprintf(w, "<p>Report failed: %s</p>", err)
		}
	})
	api("/api/evidence", func(w http.ResponseWriter, r *http.Request) {
		o := reportOptions(r)
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="network-evidence-`+time.Now().Format("2006-01-02")+`.zip"`)
		e.WriteEvidence(w, o)
	})
	api("/api/export/measurements.csv", func(w http.ResponseWriter, r *http.Request) {
		o := reportOptions(r)
		e.store.Flush()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="measurements-`+time.Now().Format("2006-01-02")+`.csv"`)
		w.Write([]byte{0xEF, 0xBB, 0xBF}) // BOM so Excel reads UTF-8
		e.store.ExportMeasurements(w, store.ExportOptions{From: o.From, To: o.To, DayFrom: o.DayFrom, DayTo: o.DayTo, Targets: splitParam(r, "ids"), Hourly: r.URL.Query().Get("res") == "hour", NetNames: e.networkNames()})
	})
	api("/api/export/events.csv", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="events-`+time.Now().Format("2006-01-02")+`.csv"`)
		w.Write([]byte{0xEF, 0xBB, 0xBF})
		e.store.ExportEvents(w, eventFilter(r), e.networkNames(), eventTechnical)
	})

	// networks
	api("/api/networks", func(w http.ResponseWriter, r *http.Request) {
		nets, _ := e.store.Networks()
		cfg := e.Config()
		type nv struct {
			NetworkProfile
			Prefs   NetworkPrefs `json:"prefs"`
			Current bool         `json:"current"`
		}
		var out []nv
		cur := e.netKey()
		for k, raw := range nets {
			var p NetworkProfile
			json.Unmarshal(raw, &p)
			p.Key = k
			pr := cfg.netPrefs(k)
			if pr.Router.Password != "" {
				pr.Router.Password = secretMask
			}
			out = append(out, nv{p, pr, k == cur})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Current || (!out[j].Current && out[i].Name < out[j].Name) })
		writeJSON(w, out)
	})
	post("/api/network", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Key   string
			Prefs NetworkPrefs
		}
		if !readJSON(w, r, &in) {
			return
		}
		c := e.Config()
		old := c.Networks[in.Key]
		if in.Prefs.Router.Password == secretMask {
			in.Prefs.Router.Password = old.Router.Password
		} else {
			in.Prefs.Router.Password = protect(in.Prefs.Router.Password)
		}
		c.Networks[in.Key] = in.Prefs
		if err := e.ApplyConfig(c, true); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		go e.updateIdentity()
		writeJSON(w, map[string]bool{"ok": true})
	})
	post("/api/network/forget", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Key string }
		if !readJSON(w, r, &in) {
			return
		}
		c := e.Config()
		delete(c.Networks, in.Key)
		e.ApplyConfig(c, true)
		e.store.DeleteNetwork(in.Key)
		e.store.DeleteDevices(in.Key)
		writeJSON(w, map[string]bool{"ok": true})
	})

	// alerts
	post("/api/alerts/test", func(w http.ResponseWriter, r *http.Request) {
		var c alert.Channel
		if !readJSON(w, r, &c) {
			return
		}
		old := e.Config().Notify.Channels
		for _, o := range decryptChannels(old) {
			if o.ID == c.ID {
				if c.BotToken == secretMask {
					c.BotToken = o.BotToken
				}
				if c.Token == secretMask {
					c.Token = o.Token
				}
				if c.Password == secretMask {
					c.Password = o.Password
				}
				if c.URL == secretMask {
					c.URL = o.URL
				}
			}
		}
		if err := e.alerts.Test(c); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	api("/api/alerts/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, e.alerts.LastErrors()) })

	// about & privacy
	api("/api/about", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"version": appVersion, "dataDir": e.dataDir, "services": privacyServices()})
	})
	post("/api/update/check", func(w http.ResponseWriter, r *http.Request) {
		e.checkUpdate()
		writeJSON(w, json.RawMessage(nonEmpty(e.store.GetMeta("update"), "{}")))
	})
	post("/api/update/install", func(w http.ResponseWriter, r *http.Request) {
		if err := e.startUpdate(); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		writeJSON(w, e.upd.get())
	})
	api("/api/update/progress", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, e.upd.get()) })

	// prometheus
	mux.HandleFunc("/metrics", guard(func(w http.ResponseWriter, r *http.Request) {
		if !e.Config().Metrics {
			http.NotFound(w, r)
			return
		}
		e.WriteMetrics(w)
	}, true))

	e.registerLanRoutes(api, post)
	e.registerFirewallRoutes(api, post)
	e.registerFeedbackRoutes(api)
	e.registerChangelogRoutes(api, post)
	e.registerOutsideRoutes(post)
	e.registerWiFiRoutes(api, post)
	e.registerUsageRoutes(api)
	e.registerDNSBlockRoutes(api, post)
	return mux
}

func nonEmpty(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// ---------- query helpers ----------

func intParam(r *http.Request, k string, d int) int {
	if v, err := strconv.Atoi(r.URL.Query().Get(k)); err == nil {
		return v
	}
	return d
}

func splitParam(r *http.Request, k string) []string {
	v := r.URL.Query().Get(k)
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

func timeParam(r *http.Request, k string) time.Time {
	v := r.URL.Query().Get(k)
	if ms, err := strconv.ParseInt(v, 10, 64); err == nil && ms > 0 {
		return time.UnixMilli(ms)
	}
	if t, err := time.ParseInLocation("2006-01-02T15:04", v, time.Local); err == nil {
		return t
	}
	if t, err := time.ParseInLocation("2006-01-02", v, time.Local); err == nil {
		return t
	}
	return time.Time{}
}

func rangeParams(r *http.Request, def time.Duration) (time.Time, time.Time) {
	from, to := timeParam(r, "from"), timeParam(r, "to")
	if to.IsZero() {
		to = time.Now().Add(time.Minute)
	}
	if from.IsZero() {
		from = to.Add(-def)
	}
	return from, to
}

// clock parses "HH:MM" into minutes since midnight.
func clock(s string) int {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0
	}
	return t.Hour()*60 + t.Minute()
}

func eventFilter(r *http.Request) store.EventFilter {
	q := r.URL.Query()
	from, to := rangeParams(r, 7*24*time.Hour)
	return store.EventFilter{From: from, To: to, DayFrom: clock(q.Get("dayFrom")), DayTo: clock(q.Get("dayTo")),
		ProblemsOnly: q.Get("problems") == "1", Levels: splitParam(r, "levels"), Layers: splitParam(r, "layers"),
		Kinds: splitParam(r, "kinds"), Network: q.Get("network"), Search: q.Get("q"), Limit: intParam(r, "limit", 500), WithNotes: true}
}

func reportOptions(r *http.Request) ReportOptions {
	q := r.URL.Query()
	from, to := rangeParams(r, 7*24*time.Hour)
	return ReportOptions{From: from, To: to, DayFrom: clock(q.Get("dayFrom")), DayTo: clock(q.Get("dayTo")),
		ProblemsOnly: q.Get("problems") == "1", Layers: splitParam(r, "layers"), Network: q.Get("network"), Privacy: q.Get("privacy") == "1"}
}

// ---------- history ----------

// Series is one target's history.
type Series struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Group  string   `json:"group"`
	Points [][9]any `json:"points"` // t, avg, min, max, p50, p95, jitter, loss%, n
	Res    string   `json:"res"`
}

// History returns per-target series; minute resolution for up to 3 days, hourly beyond.
func (e *Engine) History(ids []string, from, to time.Time, network, res string) []Series {
	if res == "" {
		res = "minute"
		if to.Sub(from) > 72*time.Hour {
			res = "hour"
		}
	}
	e.store.Flush()
	by := map[string]*Series{}
	var order []string
	fn := func(r store.Row) {
		if network != "" && r.Net != network {
			return
		}
		s := by[r.Target.ID]
		if s == nil {
			s = &Series{ID: r.Target.ID, Name: r.Target.Name, Group: r.Target.Group, Res: res}
			by[r.Target.ID] = s
			order = append(order, r.Target.ID)
		}
		a := r.A
		s.Points = append(s.Points, [9]any{a.T * 1000, f32(a.Avg), f32(a.Min), f32(a.Max), f32(a.P50), f32(a.P95), f32(a.Jit), round2(a.Loss()), a.N})
	}
	if res == "hour" {
		e.store.Hours(from, to, ids, fn)
	} else {
		e.store.Minutes(from, to, ids, fn)
	}
	out := make([]Series, 0, len(order))
	for _, id := range order {
		out = append(out, *by[id])
	}
	return out
}

func f32(v float32) any {
	if v == 0 {
		return nil
	}
	return math.Round(float64(v)*10) / 10
}

// HeatCell is one hour-of-week cell.
type HeatCell struct {
	Day  int     `json:"day"`  // 0 = Monday
	Hour int     `json:"hour"` // 0–23
	Avg  float64 `json:"avg"`
	Loss float64 `json:"loss"`
	N    int     `json:"n"`
}

// Heatmap aggregates hourly data by weekday × hour.
func (e *Engine) Heatmap(ids []string, from, to time.Time, network string) []HeatCell {
	if len(ids) == 0 {
		ids = e.groupTargetIDs("edge", "isp")
	}
	type acc struct {
		lat, loss float64
		n, ln     int
	}
	var cells [7][24]acc
	e.store.Flush()
	e.store.Hours(from, to, ids, func(r store.Row) {
		if network != "" && r.Net != network {
			return
		}
		t := time.Unix(r.A.T, 0)
		d := (int(t.Weekday()) + 6) % 7
		c := &cells[d][t.Hour()]
		if r.A.Avg > 0 {
			c.lat += float64(r.A.Avg)
			c.n++
		}
		c.loss += r.A.Loss()
		c.ln++
	})
	var out []HeatCell
	for d := 0; d < 7; d++ {
		for h := 0; h < 24; h++ {
			c := cells[d][h]
			hc := HeatCell{Day: d, Hour: h, N: c.ln}
			if c.n > 0 {
				hc.Avg = round1(c.lat / float64(c.n))
			}
			if c.ln > 0 {
				hc.Loss = round2(c.loss / float64(c.ln))
			}
			out = append(out, hc)
		}
	}
	return out
}

func listen(port int, lan bool) (net.Listener, error) {
	if lan {
		return net.Listen("tcp", fmt.Sprintf(":%d", port))
	}
	return net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
}

func privacyServices() []map[string]string {
	return []map[string]string{
		{"name": "Cloudflare", "why": "Public IP and nearest data centre (cdn-cgi/trace), speed tests, DNS-over-HTTPS checks, latency probes", "sees": "Your public IP address"},
		{"name": "Team Cymru", "why": "Looks up which network (ISP) an IP address belongs to, via DNS", "sees": "IP addresses of your ISP and of routers on traceroutes (not websites you visit)"},
		{"name": "RIPEstat & RIPE Atlas", "why": "Finds your ISP's upstream networks and measurement servers in your country", "sees": "Your ISP's network number, your public IP"},
		{"name": "Block lists (only when DNS blocking is on)", "why": "DNS blocking: the helper downloads the block lists you chose once a day (GitHub, AdGuard, OISD or the addresses you added)", "sees": "Your public IP. Nothing about which sites you visit: every lookup is checked on this PC"},
		{"name": "RIPEstat address lists (can be turned off)", "why": "Data use per app: lists of your ISP's and your country's address ranges, downloaded once a day, so each destination is sorted on this PC", "sees": "Your ISP's network number and your country code. Never the addresses your apps connect to"},
		{"name": "Speedtest.net server list", "why": "Finds ISP-hosted test servers in your country", "sees": "Your public IP"},
		{"name": "Google, Quad9, OpenDNS…", "why": "DNS and latency checks", "sees": "Your public IP"},
		{"name": "Discord, WhatsApp, Telegram and other apps you enable", "why": "App checks connect to their servers exactly like the apps do (no login, no data sent)", "sees": "Your public IP"},
		{"name": "Valve (Steam)", "why": "Daily list of game relay servers", "sees": "Your public IP"},
		{"name": "Wireshark.org (can be turned off)", "why": "Monthly download of the public list of device makers (MAC prefixes), to name your router's brand and, with network watch on, your devices. Nothing about your devices is sent", "sees": "Your public IP"},
		{"name": "Globalping (can be turned off)", "why": "When a server keeps failing, asks test points in your country and abroad to try it too, to tell whether it's your network or the server. A few times a day at most, or when you press Check from outside", "sees": "Only that server's name or address, and your public IP"},
		{"name": "GitHub", "why": "Checks once a day whether a newer version exists (can be turned off), and downloads it only when you press Download and install", "sees": "Your public IP"},
		{"name": "M-Lab (only if you allow it)", "why": "Optional speed test; M-Lab publishes the results including your IP address as open data", "sees": "Your public IP — published"},
		{"name": "Your alert services (only if you set them up)", "why": "Telegram, Discord, ntfy, email or webhook", "sees": "The alert text"},
	}
}
