package store

import (
	"encoding/csv"
	"fmt"
	"io"
	"strings"
	"time"
)

// CSVSafe neutralises values that spreadsheet apps would treat as formulas.
func CSVSafe(v string) string {
	v = strings.NewReplacer("\r", " ", "\n", " ").Replace(v)
	if v != "" && strings.ContainsAny(v[:1], "=+-@\t") {
		v = "'" + v
	}
	return v
}

// ExportOptions select what goes into a CSV export.
type ExportOptions struct {
	From, To time.Time
	DayFrom  int // daily time window, minutes since midnight (0,0 = all day)
	DayTo    int
	Targets  []string
	Hourly   bool // export hourly summaries instead of minutes
	NetNames map[string]string
}

// ExportMeasurements writes per-minute (or hourly) measurements as CSV that opens
// directly in Excel or Google Sheets.
func (s *Store) ExportMeasurements(w io.Writer, o ExportOptions) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"time", "network", "target_id", "target_name", "group", "method", "probes", "lost", "loss_pct", "avg_ms", "min_ms", "max_ms", "median_ms", "p95_ms", "jitter_ms"})
	q := s.Minutes
	layout := "2006-01-02 15:04"
	if o.Hourly {
		q = s.Hours
	}
	var werr error
	err := q(o.From, o.To, o.Targets, func(r Row) {
		if werr != nil {
			return
		}
		t := time.Unix(r.A.T, 0)
		if !InDayWindow(t, o.DayFrom, o.DayTo) {
			return
		}
		net := r.Net
		if n := o.NetNames[net]; n != "" {
			net = n
		}
		werr = cw.Write([]string{
			t.Format(layout), CSVSafe(net), CSVSafe(r.Target.ID), CSVSafe(r.Target.Name), CSVSafe(r.Target.Group), r.Target.Method,
			fmt.Sprint(r.A.N), fmt.Sprint(r.A.Lost), fmt.Sprintf("%.2f", r.A.Loss()),
			f2(r.A.Avg), f2(r.A.Min), f2(r.A.Max), f2(r.A.P50), f2(r.A.P95), f2(r.A.Jit),
		})
	})
	cw.Flush()
	if werr != nil {
		return werr
	}
	if err != nil {
		return err
	}
	return cw.Error()
}

func f2(v float32) string { return fmt.Sprintf("%.2f", v) }

// ExportEvents writes events as CSV.
// technical, when set, adds a "technical details" column (servers, addresses).
func (s *Store) ExportEvents(w io.Writer, f EventFilter, netNames map[string]string, technical func(Event) string) error {
	f.WithNotes = true
	evs, err := s.Events(f)
	if err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	cw.Write([]string{"time", "level", "kind", "layer", "network", "title", "details", "duration", "notes", "technical details"})
	for i := len(evs) - 1; i >= 0; i-- {
		e := evs[i]
		net := e.Network
		if n := netNames[net]; n != "" {
			net = n
		}
		dur := ""
		if e.DurMs > 0 {
			dur = (time.Duration(e.DurMs) * time.Millisecond).Round(time.Second).String()
		}
		tech := ""
		if technical != nil {
			tech = technical(e)
		}
		var notes []string
		for _, n := range e.Notes {
			notes = append(notes, n.Text)
		}
		cw.Write([]string{time.UnixMilli(e.T).Format("2006-01-02 15:04:05"), e.Level, e.Kind, e.Layer, CSVSafe(net),
			CSVSafe(e.Title), CSVSafe(e.Detail), dur, CSVSafe(strings.Join(notes, " | ")), CSVSafe(tech)})
	}
	cw.Flush()
	return cw.Error()
}
