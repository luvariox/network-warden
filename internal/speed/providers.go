package speed

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/m-lab/ndt7-client-go"
	"github.com/m-lab/ndt7-client-go/spec"
)

// OoklaServers returns Speedtest.net servers for a search term (country or city).
// Most are hosted by ISPs, which is what makes "domestic speed" meaningful.
func OoklaServers(search string, limit int, domestic bool) ([]Server, error) {
	var list []struct {
		URL     string `json:"url"`
		Name    string `json:"name"`
		Sponsor string `json:"sponsor"`
		Host    string `json:"host"`
		CC      string `json:"cc"`
	}
	u := fmt.Sprintf("https://www.speedtest.net/api/js/servers?engine=js&https_functional=true&limit=%d&search=%s", limit, url.QueryEscape(search))
	if err := getJSON(u, &list); err != nil {
		return nil, err
	}
	var out []Server
	for _, s := range list {
		if s.Host == "" {
			continue
		}
		base := "https://" + s.Host
		out = append(out, Server{Provider: "ookla", Name: s.Sponsor, Location: s.Name, Domestic: domestic, Host: hostOnly(s.Host),
			DownURL: base + "/download?size=25000000", UpURL: base + "/upload"})
	}
	return out, nil
}

// LibreSpeedServers returns the public LibreSpeed server list.
func LibreSpeedServers() ([]Server, error) {
	var list []struct {
		Name   string `json:"name"`
		Server string `json:"server"`
		DlURL  string `json:"dlURL"`
		UlURL  string `json:"ulURL"`
	}
	if err := getJSON("https://librespeed.org/backend-servers/servers.php", &list); err != nil {
		return nil, err
	}
	var out []Server
	for _, s := range list {
		base := s.Server
		if strings.HasPrefix(base, "//") {
			base = "https:" + base
		}
		if !strings.HasPrefix(base, "https://") {
			continue
		}
		if !strings.HasSuffix(base, "/") {
			base += "/"
		}
		out = append(out, Server{Provider: "librespeed", Name: s.Name, DownURL: base + s.DlURL + "?ckSize=100", UpURL: base + s.UlURL})
	}
	return out, nil
}

// hostOnly strips the port from "host:8080".
func hostOnly(h string) string {
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") {
		return h[:i]
	}
	return h
}

// GoogleCache downloads a large public file from Google's download network.
// Many ISPs host Google caches (GGC) inside their network, so this usually
// measures the ISP's cache; the route note says who actually served it.
var GoogleCache = Server{Provider: "google", Name: "Google downloads", Route: "cache",
	Host: "dl.google.com", DownURL: "https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb"}

func getJSON(u string, v any) error {
	c := &http.Client{Timeout: 15 * time.Second}
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("User-Agent", "NetworkWarden/2.0")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(v)
}

// runNDT7 runs one M-Lab ndt7 phase (single connection, ~10 s, server-chosen).
func runNDT7(ctx context.Context, dir string, total *atomic.Int64, report func(float64, float64)) transferResult {
	c := ndt7.NewClient("network-warden", "2.0")
	tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var ch <-chan spec.Measurement
	var err error
	if dir == "up" {
		ch, err = c.StartUpload(tctx)
	} else {
		ch, err = c.StartDownload(tctx)
	}
	if err != nil {
		return transferResult{err: fmt.Errorf("M-Lab: %v", err)}
	}
	var r transferResult
	var lastBytes, lastEl int64
	for m := range ch {
		if m.AppInfo == nil || m.AppInfo.ElapsedTime <= 0 {
			continue
		}
		// the client counts its own bytes for upload, the server's AppInfo for download
		if (dir == "up") != (m.Origin == spec.OriginClient) {
			continue
		}
		b, el := m.AppInfo.NumBytes, m.AppInfo.ElapsedTime
		if el > lastEl && b >= lastBytes {
			inst := float64(b-lastBytes) * 8 / float64(el-lastEl) // bits per µs = Mbps
			if lastEl > 0 {
				r.samples = append(r.samples, inst)
			}
			total.Add(b - lastBytes)
			report(inst, float64(el)/10e6)
		}
		lastBytes, lastEl = b, el
	}
	r.bytes = lastBytes
	if lastEl > 0 {
		r.mbps = float64(lastBytes) * 8 / float64(lastEl)
	} else {
		r.err = fmt.Errorf("M-Lab test returned no data")
	}
	return r
}
