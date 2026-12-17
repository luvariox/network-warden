package main

import (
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

// hashPassword uses a salted SHA-256 (the dashboard is local; this only stops casual access).
func hashPassword(pw string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	h := sha256.Sum256(append(salt, []byte(pw)...))
	return hex.EncodeToString(salt) + ":" + hex.EncodeToString(h[:])
}

func checkPassword(stored, pw string) bool {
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
		cfg := e.Config()
		if !checkPassword(cfg.Dashboard.PasswordHash, in.Password) {
			time.Sleep(time.Second)
			jsonErr(w, 401, "Wrong password")
			return
		}
		tok := make([]byte, 24)
		rand.Read(tok)
		id := hex.EncodeToString(tok)
		s.mu.Lock()
		s.sessions[id] = time.Now().Add(30 * 24 * time.Hour)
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
		e.store.ExportEvents(w, eventFilter(r), e.networkNames())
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
		{"name": "Speedtest.net server list", "why": "Finds ISP-hosted test servers in your country", "sees": "Your public IP"},
		{"name": "Google, Quad9, OpenDNS…", "why": "DNS and latency checks", "sees": "Your public IP"},
		{"name": "Discord, WhatsApp, Telegram and other apps you enable", "why": "App checks connect to their servers exactly like the apps do (no login, no data sent)", "sees": "Your public IP"},
		{"name": "Valve (Steam)", "why": "Daily list of game relay servers", "sees": "Your public IP"},
		{"name": "Wireshark.org (only with network watch on)", "why": "Monthly download of the public list of device makers (MAC prefixes)", "sees": "Your public IP"},
		{"name": "GitHub", "why": "Checks once a day whether a newer version exists (can be turned off)", "sees": "Your public IP"},
		{"name": "M-Lab (only if you allow it)", "why": "Optional speed test; M-Lab publishes the results including your IP address as open data", "sees": "Your public IP — published"},
		{"name": "Your alert services (only if you set them up)", "why": "Telegram, Discord, ntfy, email or webhook", "sees": "The alert text"},
	}
}
