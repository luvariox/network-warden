package main

import (
	"fmt"
	"io"
	"strings"
)

func promEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// WriteMetrics outputs Prometheus text format (for Grafana users).
func (e *Engine) WriteMetrics(w io.Writer) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	fmt.Fprintln(w, "# HELP nw_latency_ms Average round-trip time over the recent window.")
	fmt.Fprintln(w, "# TYPE nw_latency_ms gauge")
	for _, id := range e.order {
		ts := e.targets[id]
		if ts == nil || !ts.T.Enabled || ts.stats.N == 0 {
			continue
		}
		l := fmt.Sprintf(`target="%s",name="%s",group="%s"`, promEscape(id), promEscape(ts.T.Name), promEscape(ts.T.Group))
		fmt.Fprintf(w, "nw_latency_ms{%s} %.2f\n", l, ts.stats.Avg)
	}
	fmt.Fprintln(w, "# HELP nw_loss_ratio Packet loss over the recent window (0-1).")
	fmt.Fprintln(w, "# TYPE nw_loss_ratio gauge")
	for _, id := range e.order {
		ts := e.targets[id]
		if ts == nil || !ts.T.Enabled || ts.stats.N == 0 {
			continue
		}
		fmt.Fprintf(w, "nw_loss_ratio{target=\"%s\"} %.4f\n", promEscape(id), ts.stats.Loss/100)
	}
	fmt.Fprintln(w, "# HELP nw_jitter_ms Average jitter over the recent window.")
	fmt.Fprintln(w, "# TYPE nw_jitter_ms gauge")
	for _, id := range e.order {
		ts := e.targets[id]
		if ts == nil || !ts.T.Enabled || ts.stats.N == 0 {
			continue
		}
		fmt.Fprintf(w, "nw_jitter_ms{target=\"%s\"} %.2f\n", promEscape(id), ts.stats.Jitter)
	}
	fmt.Fprintln(w, "# HELP nw_status Overall status (0 ok, 1 warn, 2 bad, 3 down).")
	fmt.Fprintln(w, "# TYPE nw_status gauge")
	fmt.Fprintf(w, "nw_status %d\n", rank(e.diag.Level))
	fmt.Fprintln(w, "# HELP nw_app_ok App check result (1 works).")
	fmt.Fprintln(w, "# TYPE nw_app_ok gauge")
	for id, a := range e.apps {
		v := 0
		if a.Status == "ok" || a.Status == "slow" {
			v = 1
		}
		fmt.Fprintf(w, "nw_app_ok{app=\"%s\"} %d\n", promEscape(id), v)
	}
	e.speed.mu.Lock()
	last := e.speed.last
	e.speed.mu.Unlock()
	if last != nil && last.Error == "" {
		fmt.Fprintln(w, "# TYPE nw_speed_down_mbps gauge")
		fmt.Fprintf(w, "nw_speed_down_mbps %.1f\nnw_speed_up_mbps %.1f\n", last.DownMbps, last.UpMbps)
	}
}
