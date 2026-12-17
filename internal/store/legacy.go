package store

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ImportLegacy imports history written by NetPulse v1 (per-day CSV files,
// events.jsonl, speedtests.jsonl, baselines.json) from oldDataDir. It is safe to
// call repeatedly: it records completion in the meta table and skips afterwards.
// Old files are left untouched.
func (s *Store) ImportLegacy(oldDataDir string, networkKeyFor func(name string) string) (ImportStats, error) {
	var st ImportStats
	if s.GetMeta("legacy_import_done") == "1" {
		return st, nil
	}
	if _, err := os.Stat(oldDataDir); err != nil {
		return st, nil
	}
	files, _ := filepath.Glob(filepath.Join(oldDataDir, "min-*.csv"))
	for _, f := range files {
		n, err := s.importMinuteCSV(f, networkKeyFor)
		st.Minutes += n
		if err != nil {
			st.Errors = append(st.Errors, fmt.Sprintf("%s: %v", filepath.Base(f), err))
		}
	}
	if n, err := s.importEvents(filepath.Join(oldDataDir, "events.jsonl"), networkKeyFor); err == nil {
		st.Events = n
	}
	if n, err := s.importSpeed(filepath.Join(oldDataDir, "speedtests.jsonl")); err == nil {
		st.SpeedTests = n
	}
	if b, err := os.ReadFile(filepath.Join(oldDataDir, "baselines.json")); err == nil {
		var m map[string]map[string]float64
		if json.Unmarshal(b, &m) == nil {
			for net, v := range m {
				s.SaveBaselines(net, v)
				st.Baselines += len(v)
			}
		}
	}
	if st.Minutes > 0 {
		var lo, hi int64
		s.db.QueryRow(`SELECT COALESCE(MIN(t),0), COALESCE(MAX(t),0) FROM minutes`).Scan(&lo, &hi)
		if lo > 0 {
			s.Rollup(time.Unix(lo, 0), time.Unix(hi, 0).Add(time.Hour))
		}
	}
	s.SetMeta("legacy_import_done", "1")
	return st, nil
}

// ImportStats summarises a legacy import.
type ImportStats struct {
	Minutes, Events, SpeedTests, Baselines int
	Errors                                 []string
}

func (s *Store) importMinuteCSV(path string, netKey func(string) string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	r := csv.NewReader(bufio.NewReader(f))
	r.FieldsPerRecord = -1
	var batch []minuteWrite
	n := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := s.insertMinutes(batch)
		n += len(batch)
		batch = batch[:0]
		return err
	}
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(rec) < 14 || rec[0] == "time" {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02 15:04", rec[0], time.Local)
		if err != nil {
			continue
		}
		pf := func(i int) float32 { v, _ := strconv.ParseFloat(rec[i], 32); return float32(v) }
		pi := func(i int) int { v, _ := strconv.Atoi(rec[i]); return v }
		net := rec[1]
		if netKey != nil {
			if k := netKey(net); k != "" {
				net = k
			}
		}
		batch = append(batch, minuteWrite{
			net: net,
			tm:  TargetMeta{ID: rec[2], Name: rec[3], Group: rec[4], Method: rec[5]},
			a:   MinuteAgg{T: t.Unix(), N: pi(6), Lost: pi(7), Avg: pf(8), Min: pf(9), Max: pf(10), P50: pf(11), P95: pf(12), Jit: pf(13)},
		})
		if len(batch) >= 2000 {
			if err := flush(); err != nil {
				return n, err
			}
		}
	}
	return n, flush()
}

func (s *Store) importEvents(path string, netKey func(string) string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	n := 0
	err = s.Tx(func(tx txExec) error {
		for sc.Scan() {
			var e struct {
				T       int64  `json:"t"`
				Level   string `json:"level"`
				Kind    string `json:"kind"`
				Key     string `json:"key"`
				Title   string `json:"title"`
				Detail  string `json:"detail"`
				DurMs   int64  `json:"durMs"`
				Network string `json:"network"`
			}
			if json.Unmarshal(sc.Bytes(), &e) != nil || e.T == 0 {
				continue
			}
			// v1 recorded the old exe's private folder path in "started" events; drop it
			if e.Kind == "start" {
				e.Detail = strings.Split(e.Detail, " · ")[0]
			}
			if _, err := tx.Exec(`INSERT INTO events(t,level,kind,key,title,detail,dur_ms,net,layer) VALUES(?,?,?,?,?,?,?,?,?)`,
				e.T, e.Level, e.Kind, e.Key, e.Title, e.Detail, e.DurMs, e.Network, legacyLayer(e.Key)); err != nil {
				return err
			}
			n++
		}
		return sc.Err()
	})
	return n, err
}

func legacyLayer(key string) string {
	switch {
	case key == "outage":
		return "isp"
	case key == "link":
		return "link"
	case strings.HasPrefix(key, "layer:"):
		switch strings.TrimPrefix(key, "layer:") {
		case "lan":
			return "lan"
		case "isp", "edge":
			return "isp"
		case "dns":
			return "dns"
		case "web":
			return "web"
		case "services":
			return "app"
		case "games":
			return "game"
		default:
			return "region"
		}
	}
	return ""
}

func (s *Store) importSpeed(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	n := 0
	err = s.Tx(func(tx txExec) error {
		for sc.Scan() {
			var r struct {
				At      int64  `json:"at"`
				Network string `json:"network"`
			}
			if json.Unmarshal(sc.Bytes(), &r) != nil || r.At == 0 {
				continue
			}
			var m map[string]any
			json.Unmarshal(sc.Bytes(), &m)
			m["legacy"] = true
			b, _ := json.Marshal(m)
			if _, err := tx.Exec(`INSERT INTO speedtests(t,net,data) VALUES(?,?,?)`, r.At, r.Network, string(b)); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}
