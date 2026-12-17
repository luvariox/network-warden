package store

import (
	"database/sql"
	"encoding/json"
	"strings"
	"sync"
	"time"
)

// Event is something worth telling the user about: an issue, a recovery, a change.
type Event struct {
	ID      int64           `json:"id"`
	T       int64           `json:"t"`               // unix ms
	Level   string          `json:"level"`           // info | ok | warn | bad
	Kind    string          `json:"kind"`            // issue | recovered | outage | outage-end | change | route | trace | speed | config | pause | device | app | security
	Key     string          `json:"key,omitempty"`   // issue key, e.g. "layer:isp"
	Layer   string          `json:"layer,omitempty"` // link | lan | isp | edge | dns | web | region | app | game | wifi | device | other
	Title   string          `json:"title"`
	Detail  string          `json:"detail,omitempty"`
	DurMs   int64           `json:"durMs,omitempty"`
	Network string          `json:"network,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
	Notes   []Note          `json:"notes,omitempty"`
}

// Problem reports whether the event describes a problem (for "problems only" reports).
func (e Event) Problem() bool {
	switch e.Kind {
	case "issue", "outage", "outage-end", "recovered", "app", "security":
		return true
	}
	return e.Level == "warn" || e.Level == "bad"
}

// Note is a user annotation on an event or on a point in time.
type Note struct {
	ID      int64  `json:"id"`
	T       int64  `json:"t"`
	EventID int64  `json:"eventId,omitempty"`
	Network string `json:"network,omitempty"`
	Text    string `json:"text"`
}

// EventLog keeps the most recent events in memory for the dashboard and writes
// every event to the database.
type EventLog struct {
	s    *Store
	mu   sync.Mutex
	list []Event
	subs []func(Event)
}

func NewEventLog(s *Store) *EventLog {
	l := &EventLog{s: s}
	evs, _ := s.Events(EventFilter{Limit: 1000})
	// stored newest-first; keep oldest-first in memory
	for i := len(evs) - 1; i >= 0; i-- {
		l.list = append(l.list, evs[i])
	}
	return l
}

// Subscribe registers fn to be called (synchronously) for each new event.
func (l *EventLog) Subscribe(fn func(Event)) {
	l.mu.Lock()
	l.subs = append(l.subs, fn)
	l.mu.Unlock()
}

// Add records an event and returns it with its ID.
func (l *EventLog) Add(e Event) Event {
	if e.T == 0 {
		e.T = time.Now().UnixMilli()
	}
	var data any
	if len(e.Data) > 0 {
		data = string(e.Data)
	}
	l.s.wmu.Lock()
	res, err := l.s.db.Exec(`INSERT INTO events(t,level,kind,key,title,detail,dur_ms,net,layer,data) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		e.T, e.Level, e.Kind, e.Key, e.Title, e.Detail, e.DurMs, e.Network, e.Layer, data)
	l.s.wmu.Unlock()
	if err == nil {
		e.ID, _ = res.LastInsertId()
	}
	l.mu.Lock()
	l.list = append(l.list, e)
	if len(l.list) > 1000 {
		l.list = append([]Event(nil), l.list[len(l.list)-1000:]...)
	}
	subs := make([]func(Event), len(l.subs))
	copy(subs, l.subs)
	l.mu.Unlock()
	for _, f := range subs {
		f(e)
	}
	return e
}

// Recent returns up to n events, newest first.
func (l *EventLog) Recent(n int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > len(l.list) {
		n = len(l.list)
	}
	out := make([]Event, n)
	for i := 0; i < n; i++ {
		out[i] = l.list[len(l.list)-1-i]
	}
	return out
}

// EventFilter selects events for history pages and reports.
type EventFilter struct {
	From, To     time.Time // zero = unbounded
	DayFrom      int       // minutes since midnight; with DayTo selects a daily time window
	DayTo        int       // exclusive; DayFrom > DayTo wraps past midnight; both 0 = whole day
	ProblemsOnly bool
	Levels       []string
	Layers       []string
	Kinds        []string
	Network      string
	Search       string
	Limit        int
	WithNotes    bool
}

// InWindow reports whether t falls inside the daily time window of f.
func (f EventFilter) InWindow(t time.Time) bool {
	return InDayWindow(t, f.DayFrom, f.DayTo)
}

// InDayWindow reports whether t's local time of day is within [from,to) minutes.
func InDayWindow(t time.Time, from, to int) bool {
	if from == 0 && to == 0 || from == to {
		return true
	}
	m := t.Hour()*60 + t.Minute()
	if from < to {
		return m >= from && m < to
	}
	return m >= from || m < to
}

// Events returns matching events, newest first.
func (s *Store) Events(f EventFilter) ([]Event, error) {
	q := `SELECT id,t,level,kind,COALESCE(key,''),COALESCE(layer,''),title,COALESCE(detail,''),COALESCE(dur_ms,0),COALESCE(net,''),data FROM events WHERE 1=1`
	var args []any
	if !f.From.IsZero() {
		q += ` AND t >= ?`
		args = append(args, f.From.UnixMilli())
	}
	if !f.To.IsZero() {
		q += ` AND t <= ?`
		args = append(args, f.To.UnixMilli())
	}
	in := func(col string, vals []string) {
		if len(vals) == 0 {
			return
		}
		q += ` AND ` + col + ` IN (` + strings.TrimSuffix(strings.Repeat("?,", len(vals)), ",") + `)`
		for _, v := range vals {
			args = append(args, v)
		}
	}
	in("level", f.Levels)
	in("layer", f.Layers)
	in("kind", f.Kinds)
	if f.Network != "" {
		q += ` AND net = ?`
		args = append(args, f.Network)
	}
	if f.Search != "" {
		q += ` AND (title LIKE ? OR detail LIKE ?)`
		like := "%" + f.Search + "%"
		args = append(args, like, like)
	}
	q += ` ORDER BY t DESC, id DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var data sql.NullString
		if err := rows.Scan(&e.ID, &e.T, &e.Level, &e.Kind, &e.Key, &e.Layer, &e.Title, &e.Detail, &e.DurMs, &e.Network, &data); err != nil {
			return nil, err
		}
		if data.Valid && data.String != "" {
			e.Data = json.RawMessage(data.String)
		}
		if f.ProblemsOnly && !e.Problem() {
			continue
		}
		if !f.InWindow(time.UnixMilli(e.T)) {
			continue
		}
		out = append(out, e)
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if f.WithNotes && len(out) > 0 {
		notes, _ := s.Notes(f.From, f.To)
		byEvent := map[int64][]Note{}
		for _, n := range notes {
			if n.EventID != 0 {
				byEvent[n.EventID] = append(byEvent[n.EventID], n)
			}
		}
		for i := range out {
			out[i].Notes = byEvent[out[i].ID]
		}
	}
	return out, nil
}

// ---------- notes ----------

func (s *Store) AddNote(n Note) (Note, error) {
	if n.T == 0 {
		n.T = time.Now().UnixMilli()
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	res, err := s.db.Exec(`INSERT INTO notes(t,event_id,net,text) VALUES(?,?,?,?)`, n.T, n.EventID, n.Network, n.Text)
	if err != nil {
		return n, err
	}
	n.ID, _ = res.LastInsertId()
	return n, nil
}

func (s *Store) DeleteNote(id int64) error { return s.exec(`DELETE FROM notes WHERE id=?`, id) }

// Notes returns notes in [from,to] (zero = unbounded), oldest first.
func (s *Store) Notes(from, to time.Time) ([]Note, error) {
	q := `SELECT id,t,COALESCE(event_id,0),COALESCE(net,''),text FROM notes WHERE 1=1`
	var args []any
	if !from.IsZero() {
		q += ` AND t >= ?`
		args = append(args, from.UnixMilli())
	}
	if !to.IsZero() {
		q += ` AND t <= ?`
		args = append(args, to.UnixMilli())
	}
	q += ` ORDER BY t`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Note
	for rows.Next() {
		var n Note
		if err := rows.Scan(&n.ID, &n.T, &n.EventID, &n.Network, &n.Text); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ---------- blobs: speed tests, traces ----------

// AddBlob stores a JSON record in a time-indexed table (speedtests | traces).
func (s *Store) AddSpeedTest(t int64, net string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.exec(`INSERT INTO speedtests(t,net,data) VALUES(?,?,?)`, t, net, string(b))
}

// msRange converts an optional time range to unix-ms bounds.
func msRange(from, to time.Time) (int64, int64) {
	lo, hi := int64(0), int64(1)<<62
	if !from.IsZero() {
		lo = from.UnixMilli()
	}
	if !to.IsZero() {
		hi = to.UnixMilli()
	}
	return lo, hi
}

// SpeedTests returns raw JSON records newest first.
func (s *Store) SpeedTests(from, to time.Time, limit int) ([]json.RawMessage, error) {
	lo, hi := msRange(from, to)
	return s.blobs(`SELECT data FROM speedtests WHERE t >= ? AND t <= ? ORDER BY t DESC LIMIT ?`, lo, hi, limit)
}

func (s *Store) AddTrace(t int64, target, net, reason string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.exec(`INSERT INTO traces(t,target,net,reason,data) VALUES(?,?,?,?,?)`, t, target, net, reason, string(b))
}

// Traces returns raw trace records (newest first) for a target, or all targets if empty.
func (s *Store) Traces(target string, from, to time.Time, limit int) ([]json.RawMessage, error) {
	lo, hi := msRange(from, to)
	if target == "" {
		return s.blobs(`SELECT data FROM traces WHERE t >= ? AND t <= ? ORDER BY t DESC LIMIT ?`, lo, hi, limit)
	}
	return s.blobs(`SELECT data FROM traces WHERE target = ? AND t >= ? AND t <= ? ORDER BY t DESC LIMIT ?`, target, lo, hi, limit)
}

func (s *Store) blobs(q string, args ...any) ([]json.RawMessage, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, json.RawMessage(d))
	}
	return out, rows.Err()
}
