package main

// Device maker lookup from the first half of a MAC address. The public list is
// downloaded once (only when network watch is on), cached in the data folder and
// refreshed monthly.

import (
	"bufio"
	"bytes"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/luvariox/network-warden/internal/probe"
)

const ouiURL = "https://www.wireshark.org/download/automated/data/manuf"

var oui struct {
	sync.RWMutex
	m      map[string]string // "AABBCC" -> maker
	loaded bool
}

func ouiFile(dataDir string) string { return filepath.Join(dataDir, "oui.txt") }

// ouiLookup names the maker for a MAC ("" if unknown or randomised).
func ouiLookup(mac string) string {
	m := normMAC(mac)
	if m == "" || isRandomMAC(m) {
		return ""
	}
	k := strings.ReplaceAll(m[:8], ":", "")
	oui.RLock()
	v := oui.m[k]
	oui.RUnlock()
	return v
}

// loadOUI reads the cached list from disk.
func loadOUI(dataDir string) {
	b, err := os.ReadFile(ouiFile(dataDir))
	if err != nil {
		return
	}
	m := parseCompactOUI(b)
	oui.Lock()
	oui.m, oui.loaded = m, len(m) > 0
	oui.Unlock()
}

func parseCompactOUI(b []byte) map[string]string {
	m := make(map[string]string, 40000)
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "\t")
		if ok && len(k) == 6 {
			m[k] = shortMaker(v)
		}
	}
	return m
}

// parseManuf converts Wireshark's manuf file to "AABBCC\tMaker" lines.
func parseManuf(r io.Reader) []byte {
	var out bytes.Buffer
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 2 {
			continue
		}
		prefix := strings.TrimSpace(f[0])
		if strings.Contains(prefix, "/") { // /28 and /36 blocks: skip, the /24 owner is close enough
			continue
		}
		h := strings.ReplaceAll(strings.ReplaceAll(strings.ToUpper(prefix), ":", ""), "-", "")
		if len(h) != 6 {
			continue
		}
		name := strings.TrimSpace(f[len(f)-1])
		if name == "" {
			name = strings.TrimSpace(f[1])
		}
		out.WriteString(h + "\t" + shortMaker(name) + "\n")
	}
	return out.Bytes()
}

// shortMaker trims legal suffixes: "TP-LINK TECHNOLOGIES CO.,LTD." -> "TP-LINK TECHNOLOGIES".
func shortMaker(s string) string {
	s = strings.TrimSpace(s)
	// "Shenzhen Tenda Technology" -> "Tenda": many makers carry their city in the name
	for _, city := range []string{"Shenzhen", "Guangzhou", "Hangzhou", "Beijing", "Shanghai", "Zhejiang", "Dongguan", "Xiamen", "Suzhou", "Wuhan", "Chengdu", "Nanjing", "Fujian", "Jiangsu", "Guangdong", "Zhuhai", "Ningbo", "Qingdao", "Tianjin", "Chongqing"} {
		if len(s) > len(city)+3 && strings.EqualFold(s[:len(city)+1], city+" ") {
			s = strings.TrimSpace(s[len(city)+1:])
			break
		}
	}
	for {
		l := strings.ToLower(s)
		trimmed := false
		for _, suf := range []string{",", ".", " inc", " ltd", " co", " corp", " corporation", " limited", " llc", " incorporation", " incorporated", " gmbh", " s.a", " ag", " co.,ltd", " co., ltd", " technologies", " technology", " electronics", " communications"} {
			if strings.HasSuffix(l, suf) && len(s) > len(suf)+2 {
				s = strings.TrimSpace(s[:len(s)-len(suf)])
				trimmed = true
				break
			}
		}
		if !trimmed {
			return s
		}
	}
}

// refreshOUI downloads the list when missing or older than 30 days.
func (e *Engine) refreshOUI() {
	path := ouiFile(e.dataDir)
	oui.RLock()
	loaded := oui.loaded
	oui.RUnlock()
	if st, err := os.Stat(path); err == nil && time.Since(st.ModTime()) < 30*24*time.Hour {
		if !loaded {
			loadOUI(e.dataDir)
			go e.updateIdentity() // the router's brand can now be named
		}
		return
	}
	req, _ := http.NewRequest("GET", ouiURL, nil)
	req.Header.Set("User-Agent", probe.UserAgent)
	c := &http.Client{Timeout: 60 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		log.Printf("oui: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Printf("oui: HTTP %d", resp.StatusCode)
		return
	}
	compact := parseManuf(io.LimitReader(resp.Body, 20<<20))
	e.usage.Add("checks", 3.2e6)
	if len(compact) < 100000 {
		log.Printf("oui: list too small (%d bytes), keeping the old one", len(compact))
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, compact, 0o644) == nil && os.Rename(tmp, path) == nil {
		loadOUI(e.dataDir)
		e.relabelDevices()
		go e.updateIdentity()
	}
}

// relabelDevices fills in makers for devices seen before the list was available.
func (e *Engine) relabelDevices() {
	l := &e.lan
	l.mu.Lock()
	var saves []Device
	for _, d := range l.devices {
		if d.Vendor == "" {
			if v := ouiLookup(d.MAC); v != "" {
				d.Vendor = v
				if d.Kind == "" {
					d.Kind = guessKind(d.Name, v)
				}
				saves = append(saves, *d)
			}
		}
	}
	key := l.net
	l.mu.Unlock()
	for _, d := range saves {
		e.store.SaveDevice(key, d.MAC, d, time.UnixMilli(d.LastSeen))
	}
}
