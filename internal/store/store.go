// Package store keeps all Network Warden history in one local SQLite file
// (data/networkwarden.db). Nothing is sent anywhere; the file can be opened with
// any SQLite viewer, and every table can be exported to CSV from the dashboard.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// MinuteAgg is one minute of measurements for one target.
type MinuteAgg struct {
	T    int64   `json:"t"` // unix seconds, start of the minute (or hour for hourly rows)
	N    int     `json:"n"`
	Lost int     `json:"lost"`
	Avg  float32 `json:"avg"`
	Min  float32 `json:"min"`
	Max  float32 `json:"max"`
	P50  float32 `json:"p50"`
	P95  float32 `json:"p95"`
	Jit  float32 `json:"jit"`
}

// Loss returns packet loss in percent.
func (m MinuteAgg) Loss() float64 {
	if m.N == 0 {
		return 0
	}
	return 100 * float64(m.Lost) / float64(m.N)
}

// TargetMeta describes a target at the time a row was written, so history stays
// readable after a target is renamed or removed.
type TargetMeta struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Group  string `json:"group"`
	Method string `json:"method"`
	Host   string `json:"host"`
}

// Row is a minute (or hour) record joined with its target and network.
type Row struct {
	Net    string
	Target TargetMeta
	A      MinuteAgg
}

type minuteWrite struct {
	net string
	tm  TargetMeta
	a   MinuteAgg
}

// Store is safe for concurrent use.
type Store struct {
	Dir string
	db  *sql.DB

	wmu      sync.Mutex // serialises writers (SQLite allows one writer)
	ch       chan minuteWrite
	dropped  int64
	done     chan struct{}
	flushReq chan chan struct{}
	closed   bool
	cmu      sync.Mutex

	targetsSeen sync.Map // id -> TargetMeta (avoid rewriting unchanged meta)
}

const schema = `
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS targets(id TEXT PRIMARY KEY, name TEXT, grp TEXT, method TEXT, host TEXT, updated INTEGER);
CREATE TABLE IF NOT EXISTS minutes(
  target TEXT NOT NULL, t INTEGER NOT NULL, net TEXT NOT NULL,
  n INTEGER, lost INTEGER, avg REAL, min REAL, max REAL, p50 REAL, p95 REAL, jit REAL,
  PRIMARY KEY(target, t, net)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS minutes_t ON minutes(t);
CREATE TABLE IF NOT EXISTS hours(
  target TEXT NOT NULL, t INTEGER NOT NULL, net TEXT NOT NULL,
  n INTEGER, lost INTEGER, avg REAL, min REAL, max REAL, p50 REAL, p95 REAL, jit REAL,
  PRIMARY KEY(target, t, net)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hours_t ON hours(t);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, t INTEGER NOT NULL, level TEXT, kind TEXT, key TEXT,
  title TEXT, detail TEXT, dur_ms INTEGER, net TEXT, layer TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS events_t ON events(t);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, t INTEGER NOT NULL, event_id INTEGER, net TEXT, text TEXT);
CREATE INDEX IF NOT EXISTS notes_t ON notes(t);
CREATE TABLE IF NOT EXISTS speedtests(id INTEGER PRIMARY KEY, t INTEGER NOT NULL, net TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS traces(id INTEGER PRIMARY KEY, t INTEGER NOT NULL, target TEXT, net TEXT, reason TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS traces_target ON traces(target, t);
CREATE TABLE IF NOT EXISTS hops(route TEXT, t INTEGER, net TEXT, ttl INTEGER, ip TEXT, asn TEXT, sent INTEGER, lost INTEGER, avg REAL, best REAL, worst REAL,
  PRIMARY KEY(route, t, ttl)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS baselines(net TEXT, target TEXT, value REAL, PRIMARY KEY(net, target)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS networks(id TEXT PRIMARY KEY, data TEXT, first_seen INTEGER, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS devices(net TEXT, mac TEXT, data TEXT, first_seen INTEGER, last_seen INTEGER, PRIMARY KEY(net, mac)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_usage(net TEXT, mac TEXT, t INTEGER, rx INTEGER, tx INTEGER, PRIMARY KEY(net, mac, t)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dns_log(id INTEGER PRIMARY KEY, t INTEGER, net TEXT, client TEXT, mac TEXT, name TEXT, qtype TEXT);
CREATE INDEX IF NOT EXISTS dns_log_t ON dns_log(t);
CREATE TABLE IF NOT EXISTS conn_log(id INTEGER PRIMARY KEY, t INTEGER, app TEXT, remote TEXT, port INTEGER, proto TEXT, host TEXT, org TEXT, cc TEXT);
CREATE INDEX IF NOT EXISTS conn_log_t ON conn_log(t);
CREATE TABLE IF NOT EXISTS app_usage(net TEXT, app TEXT, class TEXT, t INTEGER, rx INTEGER, tx INTEGER, PRIMARY KEY(t, net, app, class)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dnsblock_hits(t INTEGER, name TEXT, app TEXT, list TEXT, n INTEGER, PRIMARY KEY(t, name, app, list)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dnsblock_days(t INTEGER PRIMARY KEY, queries INTEGER, blocked INTEGER);
CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, t INTEGER, channel TEXT, data TEXT, tries INTEGER DEFAULT 0, last_error TEXT);
`

// Open creates or opens dir/networkwarden.db.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "networkwarden.db")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(p)+"?_pragma=busy_timeout(10000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("database schema: %w", err)
	}
	s := &Store{Dir: dir, db: db, ch: make(chan minuteWrite, 8192), done: make(chan struct{}), flushReq: make(chan chan struct{})}
	go s.writer()
	return s, nil
}

// DB exposes the handle for packages that own their own tables (tests, export).
func (s *Store) DB() *sql.DB { return s.db }

// ---------- meta ----------

func (s *Store) GetMeta(key string) string {
	var v string
	s.db.QueryRow(`SELECT value FROM meta WHERE key=?`, key).Scan(&v)
	return v
}

func (s *Store) SetMeta(key, value string) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, err := s.db.Exec(`INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// ---------- minute data ----------

// WriteMinute queues a minute row. It never blocks the prober for long: if the
// queue is full for more than a second the row is dropped and counted.
func (s *Store) WriteMinute(net string, tm TargetMeta, a MinuteAgg) {
	s.cmu.Lock()
	closed := s.closed
	s.cmu.Unlock()
	if closed {
		return
	}
	select {
	case s.ch <- minuteWrite{net, tm, a}:
	case <-time.After(time.Second):
		s.cmu.Lock()
		s.dropped++
		d := s.dropped
		s.cmu.Unlock()
		if d == 1 || d%100 == 0 {
			log.Printf("store: write queue full, %d minute rows dropped", d)
		}
	}
}

// Dropped reports how many rows were dropped because the disk could not keep up.
func (s *Store) Dropped() int64 {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	return s.dropped
}

func (s *Store) writer() {
	defer close(s.done)
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	var batch []minuteWrite
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := s.insertMinutes(batch); err != nil {
			log.Printf("store: %v", err)
		}
		batch = batch[:0]
	}
	for {
		select {
		case w, ok := <-s.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, w)
			if len(batch) >= 500 {
				flush()
			}
		case <-tick.C:
			flush()
		case ack := <-s.flushReq:
			// take everything already queued, then write
			for more := true; more; {
				select {
				case w, ok := <-s.ch:
					if !ok {
						more = false
						break
					}
					batch = append(batch, w)
				default:
					more = false
				}
			}
			flush()
			close(ack)
		}
	}
}

func (s *Store) insertMinutes(rows []minuteWrite) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ins, err := tx.Prepare(`INSERT OR REPLACE INTO minutes(target,t,net,n,lost,avg,min,max,p50,p95,jit) VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer ins.Close()
	for _, r := range rows {
		if old, ok := s.targetsSeen.Load(r.tm.ID); !ok || old.(TargetMeta) != r.tm {
			if _, err := tx.Exec(`INSERT INTO targets(id,name,grp,method,host,updated) VALUES(?,?,?,?,?,?)
				ON CONFLICT(id) DO UPDATE SET name=excluded.name, grp=excluded.grp, method=excluded.method, host=excluded.host, updated=excluded.updated`,
				r.tm.ID, r.tm.Name, r.tm.Group, r.tm.Method, r.tm.Host, time.Now().Unix()); err != nil {
				return err
			}
			s.targetsSeen.Store(r.tm.ID, r.tm)
		}
		a := r.a
		if _, err := ins.Exec(r.tm.ID, a.T, r.net, a.N, a.Lost, nf(a.Avg), nf(a.Min), nf(a.Max), nf(a.P50), nf(a.P95), nf(a.Jit)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func nf(f float32) float64 {
	if math.IsNaN(float64(f)) || math.IsInf(float64(f), 0) {
		return 0
	}
	return math.Round(float64(f)*100) / 100
}

// Flush waits until every queued minute row is on disk.
func (s *Store) Flush() {
	s.cmu.Lock()
	closed := s.closed
	s.cmu.Unlock()
	if closed {
		return
	}
	ack := make(chan struct{})
	select {
	case s.flushReq <- ack:
		select {
		case <-ack:
		case <-time.After(15 * time.Second):
		}
	case <-s.done:
	}
}

// Close drains the queue, writes everything and closes the database.
func (s *Store) Close() error {
	s.cmu.Lock()
	if s.closed {
		s.cmu.Unlock()
		return nil
	}
	s.closed = true
	s.cmu.Unlock()
	close(s.ch)
	select {
	case <-s.done:
	case <-time.After(15 * time.Second):
		log.Printf("store: timed out draining write queue")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return s.db.Close()
}

// Minutes returns per-minute rows in [from,to] for the given targets (all if ids is empty).
func (s *Store) Minutes(from, to time.Time, ids []string, fn func(Row)) error {
	return s.query("minutes", from, to, ids, fn)
}

// Hours returns hourly rollup rows in [from,to].
func (s *Store) Hours(from, to time.Time, ids []string, fn func(Row)) error {
	return s.query("hours", from, to, ids, fn)
}

func (s *Store) query(table string, from, to time.Time, ids []string, fn func(Row)) error {
	q := `SELECT m.target, m.t, m.net, m.n, m.lost, m.avg, m.min, m.max, m.p50, m.p95, m.jit,
		COALESCE(t.name, m.target), COALESCE(t.grp,''), COALESCE(t.method,''), COALESCE(t.host,'')
		FROM ` + table + ` m LEFT JOIN targets t ON t.id = m.target WHERE m.t >= ? AND m.t <= ?`
	args := []any{from.Unix(), to.Unix()}
	if len(ids) > 0 {
		q += ` AND m.target IN (` + strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",") + `)`
		for _, id := range ids {
			args = append(args, id)
		}
	}
	q += ` ORDER BY m.t`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r Row
		var avg, mn, mx, p50, p95, jit float64
		if err := rows.Scan(&r.Target.ID, &r.A.T, &r.Net, &r.A.N, &r.A.Lost, &avg, &mn, &mx, &p50, &p95, &jit,
			&r.Target.Name, &r.Target.Group, &r.Target.Method, &r.Target.Host); err != nil {
			return err
		}
		r.A.Avg, r.A.Min, r.A.Max, r.A.P50, r.A.P95, r.A.Jit = float32(avg), float32(mn), float32(mx), float32(p50), float32(p95), float32(jit)
		fn(r)
	}
	return rows.Err()
}

// RecentMinutes loads the last span of minutes per target (used to seed charts after restart).
func (s *Store) RecentMinutes(since time.Time) map[string][]MinuteAgg {
	out := map[string][]MinuteAgg{}
	s.Minutes(since, time.Now(), nil, func(r Row) { out[r.Target.ID] = append(out[r.Target.ID], r.A) })
	return out
}

// Rollup aggregates complete hours from minutes into the hours table. It is
// idempotent: hours are recomputed from the minutes that exist.
func (s *Store) Rollup(fromHour, toHour time.Time) error {
	from := fromHour.Truncate(time.Hour).Unix()
	to := toHour.Truncate(time.Hour).Unix()
	if to <= from {
		return nil
	}
	type key struct {
		target, net string
		h           int64
	}
	acc := map[key][]MinuteAgg{}
	rows, err := s.db.Query(`SELECT target, net, t, n, lost, avg, min, max, p50, p95, jit FROM minutes WHERE t >= ? AND t < ?`, from, to)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k key
		var a MinuteAgg
		var avg, mn, mx, p50, p95, jit float64
		if err := rows.Scan(&k.target, &k.net, &a.T, &a.N, &a.Lost, &avg, &mn, &mx, &p50, &p95, &jit); err != nil {
			rows.Close()
			return err
		}
		a.Avg, a.Min, a.Max, a.P50, a.P95, a.Jit = float32(avg), float32(mn), float32(mx), float32(p50), float32(p95), float32(jit)
		k.h = a.T / 3600 * 3600
		acc[k] = append(acc[k], a)
	}
	rows.Close()
	if len(acc) == 0 {
		return nil
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ins, err := tx.Prepare(`INSERT OR REPLACE INTO hours(target,t,net,n,lost,avg,min,max,p50,p95,jit) VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer ins.Close()
	for k, mins := range acc {
		h := Combine(mins)
		h.T = k.h
		if _, err := ins.Exec(k.target, h.T, k.net, h.N, h.Lost, nf(h.Avg), nf(h.Min), nf(h.Max), nf(h.P50), nf(h.P95), nf(h.Jit)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Combine merges several aggregates into one: sums for counts, a weighted mean for
// latency, the median of the medians, and the 95th percentile of the 95th percentiles.
func Combine(ms []MinuteAgg) MinuteAgg {
	var out MinuteAgg
	if len(ms) == 0 {
		return out
	}
	out.T = ms[0].T
	var sum, jit float64
	var k int
	var p50s, p95s []float64
	out.Min = float32(math.Inf(1))
	for _, m := range ms {
		out.N += m.N
		out.Lost += m.Lost
		ok := m.N - m.Lost
		if ok <= 0 {
			continue
		}
		sum += float64(m.Avg) * float64(ok)
		jit += float64(m.Jit) * float64(ok)
		k += ok
		if m.Min < out.Min {
			out.Min = m.Min
		}
		if m.Max > out.Max {
			out.Max = m.Max
		}
		p50s = append(p50s, float64(m.P50))
		p95s = append(p95s, float64(m.P95))
	}
	if k == 0 {
		out.Min = 0
		return out
	}
	out.Avg = float32(sum / float64(k))
	out.Jit = float32(jit / float64(k))
	out.P50 = float32(Percentile(p50s, 50))
	out.P95 = float32(Percentile(p95s, 95))
	return out
}

// Percentile uses nearest-rank on a copy of v.
func Percentile(v []float64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	c := append([]float64(nil), v...)
	sort.Float64s(c)
	i := int(math.Ceil(p/100*float64(len(c)))) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(c) {
		i = len(c) - 1
	}
	return c[i]
}

// Cleanup deletes data older than the retention settings.
func (s *Store) Cleanup(minuteDays, hourDays, eventDays, dnsDays int) error {
	now := time.Now()
	s.wmu.Lock()
	defer s.wmu.Unlock()
	stmts := []struct {
		q    string
		days int
		ms   bool
	}{
		{`DELETE FROM minutes WHERE t < ?`, minuteDays, false},
		{`DELETE FROM hops WHERE t < ?`, minuteDays, false},
		{`DELETE FROM hours WHERE t < ?`, hourDays, false},
		{`DELETE FROM device_usage WHERE t < ?`, hourDays, false},
		{`DELETE FROM app_usage WHERE t < ?`, hourDays, false},
		{`DELETE FROM events WHERE t < ?`, eventDays, true},
		{`DELETE FROM traces WHERE t < ?`, eventDays, true},
		{`DELETE FROM speedtests WHERE t < ?`, eventDays, true},
		{`DELETE FROM notes WHERE t < ?`, eventDays, true},
		{`DELETE FROM dns_log WHERE t < ?`, dnsDays, true},
		{`DELETE FROM dnsblock_hits WHERE t < ?`, dnsDays, false},
		{`DELETE FROM dnsblock_days WHERE t < ?`, hourDays, false},
		{`DELETE FROM conn_log WHERE t < ?`, dnsDays, true},
	}
	for _, st := range stmts {
		if st.days <= 0 {
			continue
		}
		cut := now.AddDate(0, 0, -st.days)
		v := cut.Unix()
		if st.ms {
			v = cut.UnixMilli()
		}
		if _, err := s.db.Exec(st.q, v); err != nil {
			return err
		}
	}
	_, err := s.db.Exec(`DELETE FROM outbox WHERE t < ?`, now.AddDate(0, 0, -7).UnixMilli())
	return err
}

// ---------- baselines ----------

func (s *Store) Baselines(net string) map[string]float64 {
	out := map[string]float64{}
	rows, err := s.db.Query(`SELECT target, value FROM baselines WHERE net=?`, net)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var v float64
		if rows.Scan(&id, &v) == nil {
			out[id] = v
		}
	}
	return out
}

func (s *Store) SaveBaselines(net string, m map[string]float64) error {
	if net == "" {
		return errors.New("no network")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for id, v := range m {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO baselines(net,target,value) VALUES(?,?,?)`, net, id, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---------- generic JSON blobs (networks, devices) ----------

func (s *Store) exec(q string, args ...any) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, err := s.db.Exec(q, args...)
	return err
}

// Exec runs a write statement under the writer lock.
func (s *Store) Exec(q string, args ...any) error { return s.exec(q, args...) }

// Query runs a read statement.
func (s *Store) Query(q string, args ...any) (*sql.Rows, error) { return s.db.Query(q, args...) }

// QueryRow runs a single-row read.
func (s *Store) QueryRow(q string, args ...any) *sql.Row { return s.db.QueryRow(q, args...) }

type txExec = *sql.Tx

// Tx runs fn in a write transaction.
func (s *Store) Tx(fn func(*sql.Tx) error) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Size returns the database size in bytes (including the WAL file).
func (s *Store) Size() int64 {
	var total int64
	for _, suf := range []string{"", "-wal", "-shm"} {
		if st, err := os.Stat(filepath.Join(s.Dir, "networkwarden.db"+suf)); err == nil {
			total += st.Size()
		}
	}
	return total
}
