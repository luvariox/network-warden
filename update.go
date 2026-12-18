package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/luvariox/network-warden/internal/store"
)

// appVersion is set at build time with -ldflags "-X main.appVersion=…".
var appVersion = "2.0.0-beta.4"

const repo = "luvariox/network-warden"

// UpdateInfo describes a newer release, if any.
type UpdateInfo struct {
	Checked   int64  `json:"checked"`
	Latest    string `json:"latest,omitempty"`
	Available bool   `json:"available"`
	URL       string `json:"url,omitempty"`
	Notes     string `json:"notes,omitempty"`
	ExeURL    string `json:"exeUrl,omitempty"`
	SumsURL   string `json:"sumsUrl,omitempty"`
}

// checkUpdate asks GitHub for the latest release. It only notifies: nothing is
// downloaded or installed until you press "Download and install". The request
// carries no personal data.
func (e *Engine) checkUpdate() {
	beta := strings.Contains(appVersion, "-")
	url := "https://api.github.com/repos/" + repo + "/releases/latest"
	if beta {
		url = "https://api.github.com/repos/" + repo + "/releases?per_page=5"
	}
	client := &http.Client{Timeout: 15 * time.Second}
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "NetworkWarden/"+appVersion)
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	type rel struct {
		Tag    string `json:"tag_name"`
		URL    string `json:"html_url"`
		Body   string `json:"body"`
		Draft  bool   `json:"draft"`
		Prerel bool   `json:"prerelease"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	var list []rel
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if beta {
		json.Unmarshal(body, &list)
	} else {
		var r rel
		if json.Unmarshal(body, &r) == nil {
			list = []rel{r}
		}
	}
	info := UpdateInfo{Checked: time.Now().UnixMilli()}
	for _, r := range list {
		if r.Draft || r.Tag == "" {
			continue
		}
		if !strings.HasPrefix(r.URL, "https://github.com/"+repo+"/") { // only ever link to our own releases
			r.URL = "https://github.com/" + repo + "/releases"
		}
		if NewerVersion(strings.TrimPrefix(r.Tag, "v"), appVersion) {
			info.Available, info.Latest, info.URL = true, strings.TrimPrefix(r.Tag, "v"), r.URL
			info.Notes = r.Body
			for _, a := range r.Assets {
				if a.Name == exeAsset && validAssetURL(a.URL, exeAsset) {
					info.ExeURL = a.URL
				}
				if a.Name == sumsAsset && validAssetURL(a.URL, sumsAsset) {
					info.SumsURL = a.URL
				}
			}
			if len(info.Notes) > 1500 {
				info.Notes = info.Notes[:1500] + "…"
			}
		}
		break
	}
	b, _ := json.Marshal(info)
	prev := e.store.GetMeta("update")
	e.store.SetMeta("update", string(b))
	if info.Available && !strings.Contains(prev, `"latest":"`+info.Latest+`"`) {
		e.addEvent(store.Event{Level: "info", Kind: "config", Title: "Network Warden " + info.Latest + " is available", Detail: "Download it from " + info.URL})
		e.notify("Update available", "Network Warden "+info.Latest+" is available. Open the dashboard → About to install it.", "info")
	}
}

// NewerVersion compares semantic versions like 2.0.1 and 2.1.0-beta.2.
func NewerVersion(a, b string) bool {
	pa, ra := splitVer(a)
	pb, rb := splitVer(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	switch {
	case ra == "" && rb != "":
		return true // release is newer than its betas
	case ra != "" && rb == "":
		return false
	}
	return comparePre(ra, rb) > 0
}

func splitVer(v string) ([3]int, string) {
	v = strings.TrimPrefix(v, "v")
	pre := ""
	if i := strings.Index(v, "-"); i >= 0 {
		v, pre = v[:i], v[i+1:]
	}
	var p [3]int
	for i, s := range strings.SplitN(v, ".", 3) {
		p[i], _ = strconv.Atoi(s)
	}
	return p, pre
}

func comparePre(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, e1 := strconv.Atoi(as[i])
		y, e2 := strconv.Atoi(bs[i])
		switch {
		case e1 == nil && e2 == nil && x != y:
			if x > y {
				return 1
			}
			return -1
		case (e1 != nil || e2 != nil) && as[i] != bs[i]:
			if as[i] > bs[i] {
				return 1
			}
			return -1
		}
	}
	return len(as) - len(bs)
}

// ---------- weekly summary & daily CSV ----------

func (e *Engine) maybeWeeklySummary() {
	now := time.Now()
	if now.Weekday() != time.Monday || now.Hour() < 9 {
		return
	}
	week := now.Format("2006-01-02")
	if e.store.GetMeta("weekly_sent") == week {
		return
	}
	s := e.BuildSummary(now.AddDate(0, 0, -7), now, ReportOptions{})
	e.store.SetMeta("weekly_sent", week)
	e.maybeNotify("weekly", "summary", "Your internet last week", s.Text, "info")
}

func (e *Engine) maybeDailyCSV() {
	now := time.Now()
	day := now.AddDate(0, 0, -1)
	key := day.Format("2006-01-02")
	if e.store.GetMeta("dailycsv") == key {
		return
	}
	dir := filepath.Join(e.dataDir, "csv")
	os.MkdirAll(dir, 0o755)
	from := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, day.Location())
	f, err := os.Create(filepath.Join(dir, "measurements-"+key+".csv"))
	if err != nil {
		return
	}
	defer f.Close()
	e.store.Flush()
	if err := e.store.ExportMeasurements(f, store.ExportOptions{From: from, To: from.AddDate(0, 0, 1), NetNames: e.networkNames()}); err != nil {
		fmt.Fprintln(f, "# export failed:", err)
	}
	e.store.SetMeta("dailycsv", key)
}
