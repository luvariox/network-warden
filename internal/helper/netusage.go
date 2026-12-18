package helper

// Per-app data usage: the helper counts bytes per program and remote address
// with Windows' network events (needs admin rights) and hands the totals to the
// app when asked. Counting starts on the first request and stops by itself when
// the app stops asking (feature off, or the app closed).

import (
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/luvariox/network-warden/internal/etw"
	"golang.org/x/sys/windows"
)

// UsageEntry is the bytes one program exchanged with one remote address since
// the previous request. IP is empty for flows that didn't fit in the table.
type UsageEntry struct {
	Path string `json:"path"`
	IP   string `json:"ip,omitempty"`
	In   uint64 `json:"in"`
	Out  uint64 `json:"out"`
}

var netUsage struct {
	sync.Mutex
	sess     *etw.Session
	lastAsk  time.Time
	paths    map[uint32]string // pid -> program path, for processes seen recently
	pathSeen map[uint32]time.Time
	err      string
}

func init() {
	fn := noteProcessStart
	etw.OnProcessStart.Store(&fn)
}

// noteProcessStart remembers the program of a new process right away, so
// one that ends within a second (before its events arrive) is still named.
func noteProcessStart(pid uint32, path string) {
	netUsage.Lock()
	defer netUsage.Unlock()
	if netUsage.paths == nil || len(netUsage.paths) > 5000 {
		netUsage.paths, netUsage.pathSeen = map[uint32]string{}, map[uint32]time.Time{}
	}
	netUsage.paths[pid], netUsage.pathSeen[pid] = path, time.Now()
}

// usageIdle stops counting when nobody asked for this long.
const usageIdle = 5 * time.Minute

func netUsageDrain() ([]UsageEntry, uint64, error) {
	netUsage.Lock()
	defer netUsage.Unlock()
	netUsage.lastAsk = time.Now()
	if netUsage.sess == nil {
		s, err := etw.Start(50000)
		if err != nil {
			return nil, 0, err
		}
		netUsage.sess = s
		if netUsage.paths == nil {
			netUsage.paths = map[uint32]string{}
			netUsage.pathSeen = map[uint32]time.Time{}
		}
		s.SetLocalAddrs(localAddrs())
		log.Printf("data usage counting started")
		go resolveLoop(s)
		return []UsageEntry{}, 0, nil
	}
	netUsage.sess.SetLocalAddrs(localAddrs())
	counts, events := netUsage.sess.Drain()
	byKey := map[[2]string]*UsageEntry{}
	for k, v := range counts {
		path := pathOf(k.PID)
		ip := ""
		if k.IP != ([16]byte{}) {
			ip = net.IP(k.IP[:]).String()
		}
		key := [2]string{strings.ToLower(path), ip}
		e := byKey[key]
		if e == nil {
			e = &UsageEntry{Path: path, IP: ip}
			byKey[key] = e
		}
		e.In += v.In
		e.Out += v.Out
	}
	final := make([]UsageEntry, 0, len(byKey))
	for _, e := range byKey {
		final = append(final, *e)
	}
	return final, events, nil
}

// resolveLoop notes the program behind each process id soon after it appears,
// so short-lived processes are still named.
func resolveLoop(s *etw.Session) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for range t.C {
		netUsage.Lock()
		if netUsage.sess != s {
			netUsage.Unlock()
			return
		}
		if time.Since(netUsage.lastAsk) > usageIdle {
			netUsage.sess = nil
			netUsage.Unlock()
			s.Stop()
			log.Printf("data usage counting stopped (not asked for %s)", usageIdle)
			return
		}
		for _, pid := range s.PIDs() {
			if _, ok := netUsage.paths[pid]; !ok {
				netUsage.paths[pid] = processPath(pid)
			}
			netUsage.pathSeen[pid] = time.Now()
		}
		for pid, at := range netUsage.pathSeen { // forget ended processes after a while (ids get reused)
			if time.Since(at) > 10*time.Minute {
				delete(netUsage.pathSeen, pid)
				delete(netUsage.paths, pid)
			}
		}
		netUsage.Unlock()
	}
}

// stopNetUsage ends counting (service stopping).
func stopNetUsage() {
	netUsage.Lock()
	s := netUsage.sess
	netUsage.sess = nil
	netUsage.Unlock()
	if s != nil {
		s.Stop()
	}
}

// pathOf names the program behind a process id (caller holds netUsage). A
// name older than a minute is checked again, since Windows reuses ids; the
// old name is kept for a process that has ended.
func pathOf(pid uint32) string {
	old, ok := netUsage.paths[pid]
	if ok && old != "" && time.Since(netUsage.pathSeen[pid]) < time.Minute {
		return old
	}
	if len(netUsage.paths) > 5000 {
		netUsage.paths, netUsage.pathSeen = map[uint32]string{}, map[uint32]time.Time{}
	}
	if p := processPath(pid); p != "" {
		netUsage.paths[pid], netUsage.pathSeen[pid] = p, time.Now()
		return p
	}
	return old
}

func processPath(pid uint32) string {
	switch pid {
	case 0:
		return "Windows (kernel)"
	case 4:
		return "Windows (System)"
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func localAddrs() []net.IP {
	var out []net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n.IP)
		}
	}
	return out
}
