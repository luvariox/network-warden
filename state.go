package main

import (
	"encoding/json"
	"runtime"
	"sort"
	"time"

	"github.com/luvariox/network-warden/internal/store"
)

type targetView struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Group    string   `json:"group"`
	Method   string   `json:"method"`
	Host     string   `json:"host"`
	Port     int      `json:"port,omitempty"`
	Enabled  bool     `json:"enabled"`
	Auto     bool     `json:"auto"`
	Tier     int      `json:"tier"`
	Note     string   `json:"note,omitempty"`
	Status   string   `json:"status"`
	Detail   string   `json:"detail"`
	Stats    Stats    `json:"stats"`
	Baseline float64  `json:"baseline"`
	Spark    [][2]any `json:"spark"`
	IP       string   `json:"ip,omitempty"`
	// failing since (unix ms) and what an outside check found
	FailingSince int64        `json:"failingSince,omitempty"`
	Outside      *outsideView `json:"outside,omitempty"`
}

type groupView struct {
	Group
	Layer LayerStatus `json:"layer"`
}

// StateView is everything the dashboard needs, refreshed every couple of seconds.
type StateView struct {
	Version   string           `json:"version"`
	Now       int64            `json:"now"`
	Started   int64            `json:"started"`
	Paused    bool             `json:"paused"`
	SetupDone bool             `json:"setupDone"`
	Preset    string           `json:"preset"`
	Diag      Diagnosis        `json:"diag"`
	Net       NetState         `json:"net"`
	Adapter   AdapterView      `json:"adapter"`
	Checks    ChecksView       `json:"checks"`
	Groups    []groupView      `json:"groups"`
	Targets   []targetView     `json:"targets"`
	Apps      []*AppState      `json:"apps"`
	Speed     SpeedView        `json:"speed"`
	Usage     UsageView        `json:"usage"`
	Events    []store.Event    `json:"events"`
	Update    json.RawMessage  `json:"update,omitempty"`
	WhatsNew  string           `json:"whatsNew,omitempty"` // version to announce after an update
	Mem       uint64           `json:"memMB"`
	DBSize    int64            `json:"dbMB"`
	Dropped   int64            `json:"droppedWrites"`
	Lan       *LanView         `json:"lan,omitempty"`
	NetPrefs  NetworkPrefs     `json:"netPrefs"`
	Issues    []map[string]any `json:"activeIssues"`
	Helper    HelperStatus     `json:"helper"`
}

// sparkOf turns the last 10 minutes of samples into ~120 points.
func sparkOf(raw []Sample, now time.Time) [][2]any {
	from := now.Add(-10 * time.Minute).UnixMilli()
	const buckets = 120
	step := int64(10 * 60 * 1000 / buckets)
	type acc struct {
		sum  float64
		n    int
		lost int
	}
	b := make([]acc, buckets)
	for _, s := range raw {
		if s.T < from {
			continue
		}
		i := int((s.T - from) / step)
		if i >= buckets {
			i = buckets - 1
		}
		if s.V < 0 {
			b[i].lost++
		} else {
			b[i].sum += float64(s.V)
			b[i].n++
		}
	}
	out := make([][2]any, 0, buckets)
	for i, a := range b {
		t := from + int64(i)*step
		switch {
		case a.n > 0:
			out = append(out, [2]any{t, round1(a.sum / float64(a.n))})
		case a.lost > 0:
			out = append(out, [2]any{t, -1})
		}
	}
	return out
}

// State builds the dashboard view.
func (e *Engine) State(withSpark bool) StateView {
	now := time.Now()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	speedView := e.speed.View()
	usage := e.usage.View()
	cfg := e.Config()
	usage.EstimateMBh = round1(EstimateMBPerHour(cfg, e.autoTargetCounts()))
	e.mu.RLock()
	v := StateView{
		Version: appVersion, Now: now.UnixMilli(), Started: e.started.UnixMilli(), Paused: e.paused,
		SetupDone: e.cfg.SetupDone, Preset: e.cfg.Preset, Diag: e.diag, Net: e.net, Adapter: e.adapter, Checks: e.checks,
		Speed: speedView, Usage: usage, Mem: ms.Sys >> 20, NetPrefs: maskedPrefs(e.cfg.netPrefs(e.net.Key)),
	}
	byID := map[string]LayerStatus{}
	for _, l := range e.diag.Layers {
		byID[l.ID] = l
	}
	for _, g := range e.cfg.Groups {
		v.Groups = append(v.Groups, groupView{Group: g, Layer: byID[g.ID]})
	}
	for _, id := range e.order {
		ts := e.targets[id]
		if ts == nil {
			continue
		}
		tv := targetView{ID: id, Name: ts.T.Name, Group: ts.T.Group, Method: ts.T.Method, Host: ts.T.Host, Port: ts.T.Port,
			Enabled: ts.T.Enabled, Auto: ts.T.Auto, Tier: ts.T.Tier, Note: ts.T.Note, Status: ts.status, Detail: ts.detail,
			Stats: ts.stats, Baseline: round1(ts.baseline)}
		if ts.ip != nil {
			tv.IP = ts.ip.String()
		}
		if !ts.out.failingSince.IsZero() {
			tv.FailingSince = ts.out.failingSince.UnixMilli()
		}
		tv.Outside = ts.outsideViewLocked()
		if withSpark {
			tv.Spark = sparkOf(ts.raw, now)
		}
		if tv.Status == "" {
			tv.Status = "unknown"
		}
		if !tv.Enabled {
			tv.Status = "off"
		}
		v.Targets = append(v.Targets, tv)
	}
	for _, a := range e.apps {
		c := *a
		v.Apps = append(v.Apps, &c)
	}
	for k, is := range e.issues {
		if is.active {
			v.Issues = append(v.Issues, map[string]any{"key": k, "level": is.level, "title": is.title, "since": is.startedAt.UnixMilli(), "eventId": is.eventID})
		}
	}
	e.mu.RUnlock()
	order := map[string]int{}
	for i, a := range appCatalogue() {
		order[a.ID] = i
	}
	sort.Slice(v.Apps, func(i, j int) bool { return order[v.Apps[i].ID] < order[v.Apps[j].ID] })
	v.Events = e.events.Recent(60)
	if u := e.store.GetMeta("update"); u != "" {
		// saved by an earlier check, maybe by an older version of this app:
		// only offer it if it's still newer than what's running now
		var info UpdateInfo
		if json.Unmarshal([]byte(u), &info) == nil && info.Available && NewerVersion(info.Latest, appVersion) {
			v.Update = json.RawMessage(u)
		}
	}
	v.WhatsNew = e.whatsNew()
	v.DBSize = e.store.Size() >> 20
	v.Dropped = e.store.Dropped()
	v.Lan = e.lanView()
	v.Helper = helperStatus()
	return v
}

// maskedPrefs hides the stored router password from the dashboard.
func maskedPrefs(p NetworkPrefs) NetworkPrefs {
	if p.Router.Password != "" {
		p.Router.Password = secretMask
	}
	return p
}
