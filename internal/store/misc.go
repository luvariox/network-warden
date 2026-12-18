package store

import (
	"encoding/json"
	"time"

	"github.com/luvariox/network-warden/internal/alert"
)

// ---------- alert outbox (implements alert.Store) ----------

// Outbox adapts the store for the alert dispatcher.
type Outbox struct{ S *Store }

func (o Outbox) Enqueue(ch string, m alert.Message) error {
	b, _ := json.Marshal(m)
	return o.S.exec(`INSERT INTO outbox(t, channel, data) VALUES(?,?,?)`, time.Now().UnixMilli(), ch, string(b))
}

func (o Outbox) Pending() ([]alert.Queued, error) {
	rows, err := o.S.db.Query(`SELECT id, channel, data, tries FROM outbox ORDER BY id LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []alert.Queued
	for rows.Next() {
		var q alert.Queued
		var data string
		if rows.Scan(&q.ID, &q.ChannelID, &data, &q.Tries) == nil && json.Unmarshal([]byte(data), &q.Msg) == nil {
			out = append(out, q)
		}
	}
	return out, rows.Err()
}

func (o Outbox) Done(id int64) error { return o.S.exec(`DELETE FROM outbox WHERE id=?`, id) }

func (o Outbox) Failed(id int64, e string) error {
	return o.S.exec(`UPDATE outbox SET tries=tries+1, last_error=? WHERE id=?`, e, id)
}

// ---------- networks ----------

// SaveNetwork stores a network profile (JSON) by id.
func (s *Store) SaveNetwork(id string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	return s.exec(`INSERT INTO networks(id, data, first_seen, last_seen) VALUES(?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET data=excluded.data, last_seen=excluded.last_seen`, id, string(b), now, now)
}

// Networks returns all stored network profiles as raw JSON keyed by id.
func (s *Store) Networks() (map[string]json.RawMessage, error) {
	rows, err := s.db.Query(`SELECT id, data FROM networks`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var id, data string
		if rows.Scan(&id, &data) == nil {
			out[id] = json.RawMessage(data)
		}
	}
	return out, rows.Err()
}

// DeleteNetwork forgets a network profile.
func (s *Store) DeleteNetwork(id string) error { return s.exec(`DELETE FROM networks WHERE id=?`, id) }

// ---------- devices (network watch) ----------

// SaveDevice upserts a LAN device.
func (s *Store) SaveDevice(net, mac string, v any, seen time.Time) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	t := seen.UnixMilli()
	return s.exec(`INSERT INTO devices(net, mac, data, first_seen, last_seen) VALUES(?,?,?,?,?)
		ON CONFLICT(net, mac) DO UPDATE SET data=excluded.data, last_seen=excluded.last_seen`, net, mac, string(b), t, t)
}

// Devices returns stored devices for a network as raw JSON keyed by MAC.
func (s *Store) Devices(net string) (map[string]json.RawMessage, error) {
	rows, err := s.db.Query(`SELECT mac, data FROM devices WHERE net=?`, net)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var mac, data string
		if rows.Scan(&mac, &data) == nil {
			out[mac] = json.RawMessage(data)
		}
	}
	return out, rows.Err()
}

// DeleteDevices forgets every device of a network.
func (s *Store) DeleteDevices(net string) error {
	return s.exec(`DELETE FROM devices WHERE net=?`, net)
}

// AddDeviceUsage records traffic counters for a device (bytes in the hour starting t).
func (s *Store) AddDeviceUsage(net, mac string, t time.Time, rx, tx int64) error {
	h := t.Truncate(time.Hour).UnixMilli()
	return s.exec(`INSERT INTO device_usage(net, mac, t, rx, tx) VALUES(?,?,?,?,?)
		ON CONFLICT(net, mac, t) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx`, net, mac, h, rx, tx)
}

// DeviceUsage sums traffic per device since a time.
func (s *Store) DeviceUsage(net string, since time.Time) (map[string][2]int64, error) {
	rows, err := s.db.Query(`SELECT mac, SUM(rx), SUM(tx) FROM device_usage WHERE net=? AND t>=? GROUP BY mac`, net, since.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][2]int64{}
	for rows.Next() {
		var mac string
		var rx, tx int64
		if rows.Scan(&mac, &rx, &tx) == nil {
			out[mac] = [2]int64{rx, tx}
		}
	}
	return out, rows.Err()
}

// ---------- DNS log (from router syslog) ----------

// DNSEntry is one DNS query seen in router logs.
type DNSEntry struct {
	T      int64  `json:"t"`
	Client string `json:"client"`
	MAC    string `json:"mac,omitempty"`
	Name   string `json:"name"`
	QType  string `json:"qtype"`
}

// AddDNS stores DNS log entries in one transaction.
func (s *Store) AddDNS(net string, es []DNSEntry) error {
	if len(es) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	st, err := tx.Prepare(`INSERT INTO dns_log(t, net, client, mac, name, qtype) VALUES(?,?,?,?,?,?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	for _, e := range es {
		st.Exec(e.T, net, e.Client, e.MAC, e.Name, e.QType)
	}
	st.Close()
	return tx.Commit()
}

// DNSLog queries the DNS log (newest first).
func (s *Store) DNSLog(net, client, search string, from, to time.Time, limit int) ([]DNSEntry, error) {
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	a, b := msRange(from, to)
	q := `SELECT t, client, mac, name, qtype FROM dns_log WHERE t>=? AND t<? AND net=?`
	args := []any{a, b, net}
	if client != "" {
		q += ` AND (client=? OR mac=?)`
		args = append(args, client, client)
	}
	if search != "" {
		q += ` AND name LIKE ?`
		args = append(args, "%"+search+"%")
	}
	q += ` ORDER BY t DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSEntry
	for rows.Next() {
		var e DNSEntry
		var mac *string
		if rows.Scan(&e.T, &e.Client, &mac, &e.Name, &e.QType) == nil {
			if mac != nil {
				e.MAC = *mac
			}
			out = append(out, e)
		}
	}
	return out, rows.Err()
}

// TopDNS returns the most queried names per client since a time.
func (s *Store) TopDNS(net string, since time.Time, limit int) ([]map[string]any, error) {
	rows, err := s.db.Query(`SELECT client, name, COUNT(*) c FROM dns_log WHERE net=? AND t>=? GROUP BY client, name ORDER BY c DESC LIMIT ?`, net, since.UnixMilli(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var c, n string
		var cnt int
		if rows.Scan(&c, &n, &cnt) == nil {
			out = append(out, map[string]any{"client": c, "name": n, "count": cnt})
		}
	}
	return out, rows.Err()
}

// DeleteDevice forgets one device.
func (s *Store) DeleteDevice(net, mac string) error {
	return s.exec(`DELETE FROM devices WHERE net=? AND mac=?`, net, mac)
}

// AppUsageRow is the traffic of one program to one kind of destination on one day.
type AppUsageRow struct {
	Day   int64  `json:"day"` // unix ms of local midnight
	App   string `json:"app"` // program path
	Class string `json:"class"`
	Rx    int64  `json:"rx"`
	Tx    int64  `json:"tx"`
}

// AddAppUsage adds traffic for a program on the day containing t.
func (s *Store) AddAppUsage(net, app, class string, t time.Time, rx, tx int64) error {
	y, m, d := t.Date()
	day := time.Date(y, m, d, 0, 0, 0, 0, t.Location()).UnixMilli()
	return s.exec(`INSERT INTO app_usage(net, app, class, t, rx, tx) VALUES(?,?,?,?,?,?)
		ON CONFLICT(t, net, app, class) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx`, net, app, class, day, rx, tx)
}

// AppUsage lists per-day traffic since a time ("" net = every network).
func (s *Store) AppUsage(net string, since time.Time) ([]AppUsageRow, error) {
	q := `SELECT t, app, class, SUM(rx), SUM(tx) FROM app_usage WHERE t >= ?`
	args := []any{since.UnixMilli()}
	if net != "" {
		q += ` AND net = ?`
		args = append(args, net)
	}
	q += ` GROUP BY t, app, class ORDER BY t`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AppUsageRow
	for rows.Next() {
		var r AppUsageRow
		if rows.Scan(&r.Day, &r.App, &r.Class, &r.Rx, &r.Tx) == nil {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// BlockHit is how often a blocked name was asked for on one day.
type BlockHit struct {
	Day  int64  `json:"day"`
	Name string `json:"name"`
	App  string `json:"app"` // program path; "" when not known
	List string `json:"list"`
	N    int64  `json:"n"`
}

func dayStart(t time.Time) int64 {
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, t.Location()).UnixMilli()
}

// AddBlockStats records DNS blocking counts for the day containing t.
func (s *Store) AddBlockStats(t time.Time, queries, blocked int64, hits []BlockHit) error {
	day := dayStart(t)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO dnsblock_days(t, queries, blocked) VALUES(?,?,?)
		ON CONFLICT(t) DO UPDATE SET queries=queries+excluded.queries, blocked=blocked+excluded.blocked`, day, queries, blocked); err != nil {
		return err
	}
	for _, h := range hits {
		if _, err := tx.Exec(`INSERT INTO dnsblock_hits(t, name, app, list, n) VALUES(?,?,?,?,?)
			ON CONFLICT(t, name, app, list) DO UPDATE SET n=n+excluded.n`, day, h.Name, h.App, h.List, h.N); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BlockDays lists queries and blocked lookups per day since a time.
func (s *Store) BlockDays(since time.Time) ([][3]int64, error) {
	rows, err := s.db.Query(`SELECT t, queries, blocked FROM dnsblock_days WHERE t >= ? ORDER BY t`, dayStart(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][3]int64
	for rows.Next() {
		var r [3]int64
		if rows.Scan(&r[0], &r[1], &r[2]) == nil {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// BlockHits sums blocked names per name, app and list since a time.
func (s *Store) BlockHits(since time.Time) ([]BlockHit, error) {
	rows, err := s.db.Query(`SELECT name, app, list, SUM(n) FROM dnsblock_hits WHERE t >= ? GROUP BY name, app, list`, dayStart(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BlockHit
	for rows.Next() {
		var h BlockHit
		if rows.Scan(&h.Name, &h.App, &h.List, &h.N) == nil {
			out = append(out, h)
		}
	}
	return out, rows.Err()
}
