package win

import (
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// The dashboard listens on 127.0.0.1, which every account on this PC can reach.
// LocalPeerIsMe lets the server accept only programs (browsers) running as the
// same Windows user as Network Warden, so another account on a shared PC can't
// read the data or use the firewall controls.

var peerCache struct {
	sync.Mutex
	m map[string]peerEntry
}

type peerEntry struct {
	ok bool
	at time.Time
}

// LocalPeerIsMe reports whether the program at the other end of a loopback TCP
// connection (remoteAddr as seen by the server listening on serverPort) runs as
// this process's user.
func LocalPeerIsMe(remoteAddr string, serverPort int) bool {
	peerCache.Lock()
	if e, ok := peerCache.m[remoteAddr]; ok && time.Since(e.at) < time.Minute {
		peerCache.Unlock()
		return e.ok
	}
	peerCache.Unlock()
	ok := false
	if pid, err := loopbackPeerPID(remoteAddr, serverPort); err == nil {
		ok = sameUser(pid)
	}
	peerCache.Lock()
	if peerCache.m == nil || len(peerCache.m) > 500 {
		peerCache.m = map[string]peerEntry{}
	}
	peerCache.m[remoteAddr] = peerEntry{ok, time.Now()}
	peerCache.Unlock()
	return ok
}

func loopbackPeerPID(remoteAddr string, serverPort int) (uint32, error) {
	host, ps, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return 0, err
	}
	port, _ := strconv.Atoi(ps)
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return 0, errors.New("not a loopback peer")
	}
	conns, err := Connections()
	if err != nil {
		return 0, err
	}
	for _, c := range conns {
		if c.Proto == "tcp" && c.LocalPort == port && c.RemotePort == serverPort && net.ParseIP(c.LocalIP).Equal(ip) {
			return c.PID, nil
		}
	}
	return 0, errors.New("connection not found")
}

var me struct {
	once    sync.Once
	sid     *windows.SID
	session uint32
}

func sameUser(pid uint32) bool {
	me.once.Do(func() {
		if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
			me.sid, _ = u.User.Sid.Copy()
		}
		windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &me.session)
	})
	if pid == windows.GetCurrentProcessId() {
		return true
	}
	if me.sid == nil {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false // another account's program (we can't even look at it)
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) == nil {
		defer tok.Close()
		if u, err := tok.GetTokenUser(); err == nil {
			return u.User.Sid.Equals(me.sid)
		}
	}
	// token not readable (e.g. an elevated browser): same desktop session counts
	var sess uint32
	return windows.ProcessIdToSessionId(pid, &sess) == nil && sess == me.session && sess != 0
}
