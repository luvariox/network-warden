package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestWriteMinuteAndCloseDrainsQueue(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local).Unix()
	for i := 0; i < 300; i++ {
		s.WriteMinute("AS1", TargetMeta{ID: "x", Name: "X", Group: "edge", Method: "icmp"}, MinuteAgg{T: base + int64(i)*60, N: 10, Lost: 1, Avg: 20})
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	n := 0
	s2.Minutes(time.Unix(base, 0), time.Unix(base+400*60, 0), nil, func(r Row) {
		n++
		if r.Target.Name != "X" || r.Net != "AS1" {
			t.Fatalf("bad row %+v", r)
		}
	})
	if n != 300 {
		t.Fatalf("expected 300 rows after close, got %d (data lost on quit)", n)
	}
}

func TestWriteAfterCloseIsIgnored(t *testing.T) {
	s, _ := Open(t.TempDir())
	s.Close()
	s.WriteMinute("n", TargetMeta{ID: "a"}, MinuteAgg{T: 1}) // must not panic
}

func TestCombine(t *testing.T) {
	c := Combine([]MinuteAgg{
		{N: 10, Lost: 0, Avg: 10, Min: 5, Max: 20, P50: 10, P95: 18, Jit: 2},
		{N: 10, Lost: 5, Avg: 40, Min: 30, Max: 60, P50: 40, P95: 55, Jit: 6},
		{N: 4, Lost: 4},
	})
	if c.N != 24 || c.Lost != 9 {
		t.Fatalf("counts %d/%d", c.N, c.Lost)
	}
	// weighted: (10*10 + 40*5)/15 = 20
	if c.Avg < 19.99 || c.Avg > 20.01 {
		t.Fatalf("avg %v", c.Avg)
	}
	if c.Min != 5 || c.Max != 60 || c.P95 != 55 {
		t.Fatalf("min/max/p95 %v %v %v", c.Min, c.Max, c.P95)
	}
	if z := Combine(nil); z.N != 0 {
		t.Fatal("empty combine")
	}
	if allLost := Combine([]MinuteAgg{{N: 3, Lost: 3}}); allLost.Min != 0 || allLost.Avg != 0 {
		t.Fatalf("all lost: %+v", allLost)
	}
}

func TestRollupHours(t *testing.T) {
	s := open(t)
	h := time.Date(2026, 12, 1, 9, 0, 0, 0, time.Local)
	for i := 0; i < 60; i++ {
		s.WriteMinute("n", TargetMeta{ID: "a", Name: "A"}, MinuteAgg{T: h.Unix() + int64(i*60), N: 2, Lost: 0, Avg: float32(10 + i%2), P50: 10, P95: 12})
	}
	s.WriteMinute("n", TargetMeta{ID: "a", Name: "A"}, MinuteAgg{T: h.Add(time.Hour).Unix(), N: 2, Avg: 99})
	s.Flush()
	if err := s.Rollup(h, h.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var rows []Row
	s.Hours(h, h.Add(2*time.Hour), nil, func(r Row) { rows = append(rows, r) })
	if len(rows) != 1 {
		t.Fatalf("expected 1 complete hour, got %d", len(rows))
	}
	if rows[0].A.N != 120 || rows[0].A.Avg < 10.4 || rows[0].A.Avg > 10.6 {
		t.Fatalf("hour agg %+v", rows[0].A)
	}
	// idempotent
	if err := s.Rollup(h, h.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func TestEventsFilterAndWindow(t *testing.T) {
	s := open(t)
	l := NewEventLog(s)
	day := time.Date(2026, 12, 2, 0, 0, 0, 0, time.Local)
	add := func(h int, level, kind string) {
		l.Add(Event{T: day.Add(time.Duration(h) * time.Hour).UnixMilli(), Level: level, Kind: kind, Title: kind, Layer: "isp"})
	}
	add(8, "bad", "outage")
	add(20, "bad", "issue")
	add(21, "info", "config")
	add(23, "ok", "recovered")
	evs, err := s.Events(EventFilter{DayFrom: 19 * 60, DayTo: 22 * 60})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("window 19-22: got %d", len(evs))
	}
	evs, _ = s.Events(EventFilter{DayFrom: 19 * 60, DayTo: 22 * 60, ProblemsOnly: true})
	if len(evs) != 1 || evs[0].Kind != "issue" {
		t.Fatalf("problems only: %+v", evs)
	}
	// window wrapping midnight 22:00-09:00
	evs, _ = s.Events(EventFilter{DayFrom: 22 * 60, DayTo: 9 * 60})
	if len(evs) != 2 {
		t.Fatalf("wrap window: got %d", len(evs))
	}
	if r := l.Recent(10); len(r) != 4 || r[0].Kind != "recovered" {
		t.Fatalf("recent order: %+v", r)
	}
}

func TestNotesAttachToEvents(t *testing.T) {
	s := open(t)
	l := NewEventLog(s)
	e := l.Add(Event{Level: "bad", Kind: "outage", Title: "down"})
	if _, err := s.AddNote(Note{EventID: e.ID, Text: "ISP ticket #4821"}); err != nil {
		t.Fatal(err)
	}
	evs, _ := s.Events(EventFilter{WithNotes: true})
	if len(evs) != 1 || len(evs[0].Notes) != 1 || evs[0].Notes[0].Text != "ISP ticket #4821" {
		t.Fatalf("notes: %+v", evs)
	}
}

func TestExportCSVIsSafe(t *testing.T) {
	s := open(t)
	now := time.Now().Truncate(time.Minute)
	s.WriteMinute("n", TargetMeta{ID: "a", Name: "=HYPERLINK(\"x\")", Group: "g"}, MinuteAgg{T: now.Unix(), N: 4, Lost: 1, Avg: 12.345})
	s.Flush()
	var b bytes.Buffer
	if err := s.ExportMeasurements(&b, ExportOptions{From: now.Add(-time.Hour), To: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "'=HYPERLINK") {
		t.Fatalf("formula not neutralised:\n%s", out)
	}
	if !strings.Contains(out, "25.00") {
		t.Fatalf("loss pct missing:\n%s", out)
	}
}

func TestImportLegacy(t *testing.T) {
	old := t.TempDir()
	csv := "time,network,target_id,target_name,group,method,probes,lost,avg_ms,min_ms,max_ms,p50_ms,p95_ms,jitter_ms\n" +
		"2026-12-09 09:44,AMBERIT-BD-AS - AmberIT Limited,sg-aws,AWS Singapore,sg,tcp,8,1,778.59,54.50,2090.66,1059.67,2090.66,844.65\n" +
		"garbage line\n" +
		"2026-12-09 09:45,AMBERIT-BD-AS - AmberIT Limited,sg-aws,AWS Singapore,sg,tcp,8,0,70,54.50,90,70,90,4\n"
	os.WriteFile(filepath.Join(old, "min-2026-12-09.csv"), []byte(csv), 0o644)
	os.WriteFile(filepath.Join(old, "events.jsonl"), []byte(`{"t":1796774198135,"level":"info","kind":"start","title":"NetPulse started","detail":"Version 1.0.0 · data in C:\\Users\\X\\secret"}`+"\n"+`{"t":1796774199000,"level":"bad","kind":"outage","key":"outage","title":"Internet outage"}`+"\n"), 0o644)
	os.WriteFile(filepath.Join(old, "baselines.json"), []byte(`{"AS24342":{"sg-aws":55.5}}`), 0o644)
	s := open(t)
	st, err := s.ImportLegacy(old, func(name string) string { return "AS24342" })
	if err != nil {
		t.Fatal(err)
	}
	if st.Minutes != 2 || st.Events != 2 || st.Baselines != 1 {
		t.Fatalf("stats %+v", st)
	}
	evs, _ := s.Events(EventFilter{})
	for _, e := range evs {
		if strings.Contains(e.Detail, "secret") {
			t.Fatal("private path leaked from legacy start event")
		}
	}
	if b := s.Baselines("AS24342"); b["sg-aws"] != 55.5 {
		t.Fatalf("baseline %v", b)
	}
	// second call is a no-op
	st2, _ := s.ImportLegacy(old, nil)
	if st2.Minutes != 0 {
		t.Fatal("import ran twice")
	}
	var hours int
	s.Hours(time.Unix(0, 0), time.Now(), nil, func(Row) { hours++ })
	if hours != 1 {
		t.Fatalf("expected rollup after import, got %d hours", hours)
	}
}

func TestInDayWindow(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 1, 1, h, m, 0, 0, time.Local) }
	cases := []struct {
		t        time.Time
		from, to int
		want     bool
	}{
		{at(10, 0), 0, 0, true},
		{at(19, 0), 19 * 60, 23 * 60, true},
		{at(23, 0), 19 * 60, 23 * 60, false},
		{at(23, 30), 22 * 60, 6 * 60, true},
		{at(5, 59), 22 * 60, 6 * 60, true},
		{at(6, 0), 22 * 60, 6 * 60, false},
	}
	for _, c := range cases {
		if got := InDayWindow(c.t, c.from, c.to); got != c.want {
			t.Errorf("%v in [%d,%d) = %v want %v", c.t.Format("15:04"), c.from, c.to, got, c.want)
		}
	}
}

func TestCleanup(t *testing.T) {
	s := open(t)
	old := time.Now().AddDate(0, 0, -40)
	s.WriteMinute("n", TargetMeta{ID: "a"}, MinuteAgg{T: old.Unix(), N: 1})
	s.WriteMinute("n", TargetMeta{ID: "a"}, MinuteAgg{T: time.Now().Unix(), N: 1})
	s.Flush()
	if err := s.Cleanup(30, 400, 400, 14); err != nil {
		t.Fatal(err)
	}
	n := 0
	s.Minutes(time.Unix(0, 0), time.Now().Add(time.Hour), nil, func(Row) { n++ })
	if n != 1 {
		t.Fatalf("cleanup kept %d rows", n)
	}
}
