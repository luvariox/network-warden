package win

// Connection, neighbour (ARP) and process tables via the IP Helper API.
// Reading needs no admin rights; closing a TCP connection does (SetTcpEntry).

import (
	"encoding/binary"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procGetExtendedTcpTable = modIphlp.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modIphlp.NewProc("GetExtendedUdpTable")
	procGetIpNetTable       = modIphlp.NewProc("GetIpNetTable")
	procSendARP             = modIphlp.NewProc("SendARP")
	procSetTcpEntry         = modIphlp.NewProc("SetTcpEntry")
)

const (
	tcpTableOwnerPidAll = 5
	udpTableOwnerPid    = 1
	afInet              = 2
	afInet6             = 23
)

// TCP states (MIB_TCP_STATE).
var tcpStates = map[uint32]string{1: "closed", 2: "listen", 3: "syn-sent", 4: "syn-received", 5: "established", 6: "fin-wait-1",
	7: "fin-wait-2", 8: "close-wait", 9: "closing", 10: "last-ack", 11: "time-wait", 12: "delete"}

// Conn is one socket from the connection tables.
type Conn struct {
	Proto      string `json:"proto"` // tcp | udp
	Family     int    `json:"family"`
	LocalIP    string `json:"localIp"`
	LocalPort  int    `json:"localPort"`
	RemoteIP   string `json:"remoteIp,omitempty"`
	RemotePort int    `json:"remotePort,omitempty"`
	State      string `json:"state"`
	PID        uint32 `json:"pid"`
}

func callTable(proc *windows.LazyProc, family, class uint32) ([]byte, error) {
	var size uint32
	proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
	for i := 0; i < 4; i++ {
		if size == 0 {
			size = 4096
		}
		buf := make([]byte, size+4096)
		size = uint32(len(buf))
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
		if r == 0 {
			return buf, nil
		}
		if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil, windows.Errno(r)
		}
	}
	return nil, fmt.Errorf("table keeps growing")
}

// Connections lists all TCP and UDP sockets with their owning process.
func Connections() ([]Conn, error) {
	var out []Conn
	// TCP v4: MIB_TCPROW_OWNER_PID {state, localAddr, localPort, remoteAddr, remotePort, pid} = 24 bytes
	if b, err := callTable(procGetExtendedTcpTable, afInet, tcpTableOwnerPidAll); err == nil {
		n := binary.LittleEndian.Uint32(b)
		for i := uint32(0); i < n; i++ {
			r := b[4+i*24:]
			c := Conn{Proto: "tcp", Family: 4,
				State:      tcpStates[binary.LittleEndian.Uint32(r[0:])],
				LocalIP:    net.IP(r[4:8]).String(),
				LocalPort:  int(binary.BigEndian.Uint16(r[8:10])),
				RemoteIP:   net.IP(r[12:16]).String(),
				RemotePort: int(binary.BigEndian.Uint16(r[16:18])),
				PID:        binary.LittleEndian.Uint32(r[20:])}
			if c.State == "listen" {
				c.RemoteIP, c.RemotePort = "", 0
			}
			out = append(out, c)
		}
	} else {
		return nil, err
	}
	// TCP v6: MIB_TCP6ROW_OWNER_PID {localAddr[16], localScope, localPort, remoteAddr[16], remoteScope, remotePort, state, pid} = 56 bytes
	if b, err := callTable(procGetExtendedTcpTable, afInet6, tcpTableOwnerPidAll); err == nil {
		n := binary.LittleEndian.Uint32(b)
		for i := uint32(0); i < n; i++ {
			r := b[4+i*56:]
			c := Conn{Proto: "tcp", Family: 6,
				LocalIP:    net.IP(append([]byte(nil), r[0:16]...)).String(),
				LocalPort:  int(binary.BigEndian.Uint16(r[20:22])),
				RemoteIP:   net.IP(append([]byte(nil), r[24:40]...)).String(),
				RemotePort: int(binary.BigEndian.Uint16(r[44:46])),
				State:      tcpStates[binary.LittleEndian.Uint32(r[48:])],
				PID:        binary.LittleEndian.Uint32(r[52:])}
			if c.State == "listen" {
				c.RemoteIP, c.RemotePort = "", 0
			}
			out = append(out, c)
		}
	}
	// UDP v4: MIB_UDPROW_OWNER_PID {localAddr, localPort, pid} = 12 bytes
	if b, err := callTable(procGetExtendedUdpTable, afInet, udpTableOwnerPid); err == nil {
		n := binary.LittleEndian.Uint32(b)
		for i := uint32(0); i < n; i++ {
			r := b[4+i*12:]
			out = append(out, Conn{Proto: "udp", Family: 4, State: "open",
				LocalIP: net.IP(r[0:4]).String(), LocalPort: int(binary.BigEndian.Uint16(r[4:6])), PID: binary.LittleEndian.Uint32(r[8:])})
		}
	}
	// UDP v6: MIB_UDP6ROW_OWNER_PID {localAddr[16], localScope, localPort, pid} = 28 bytes
	if b, err := callTable(procGetExtendedUdpTable, afInet6, udpTableOwnerPid); err == nil {
		n := binary.LittleEndian.Uint32(b)
		for i := uint32(0); i < n; i++ {
			r := b[4+i*28:]
			out = append(out, Conn{Proto: "udp", Family: 6, State: "open",
				LocalIP: net.IP(append([]byte(nil), r[0:16]...)).String(), LocalPort: int(binary.BigEndian.Uint16(r[20:22])), PID: binary.LittleEndian.Uint32(r[24:])})
		}
	}
	return out, nil
}

// CloseTCP resets an IPv4 TCP connection. Requires administrator rights.
func CloseTCP(localIP string, localPort int, remoteIP string, remotePort int) error {
	l, r := net.ParseIP(localIP).To4(), net.ParseIP(remoteIP).To4()
	if l == nil || r == nil {
		return fmt.Errorf("only IPv4 connections can be closed directly")
	}
	var row [20]byte
	binary.LittleEndian.PutUint32(row[0:], 12) // MIB_TCP_STATE_DELETE_TCB
	copy(row[4:8], l)
	binary.BigEndian.PutUint16(row[8:10], uint16(localPort))
	copy(row[12:16], r)
	binary.BigEndian.PutUint16(row[16:18], uint16(remotePort))
	rc, _, _ := procSetTcpEntry.Call(uintptr(unsafe.Pointer(&row[0])))
	if rc != 0 {
		if rc == 317 || rc == 5 {
			return fmt.Errorf("closing connections needs the Network Warden helper (administrator)")
		}
		return windows.Errno(rc)
	}
	return nil
}

// Neighbour is an entry of the IPv4 neighbour (ARP) cache.
type Neighbour struct {
	IP      string `json:"ip"`
	MAC     string `json:"mac"`
	IfIndex uint32 `json:"ifIndex"`
	Dynamic bool   `json:"dynamic"`
}

// Neighbours reads the IPv4 ARP cache (MIB_IPNETTABLE).
func Neighbours() ([]Neighbour, error) {
	var size uint32
	procGetIpNetTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size == 0 {
		size = 4096
	}
	buf := make([]byte, size+1024)
	size = uint32(len(buf))
	if r, _, _ := procGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0); r != 0 {
		return nil, windows.Errno(r)
	}
	n := binary.LittleEndian.Uint32(buf)
	var out []Neighbour
	for i := uint32(0); i < n; i++ {
		r := buf[4+i*24:]
		plen := binary.LittleEndian.Uint32(r[4:])
		typ := binary.LittleEndian.Uint32(r[20:])
		if plen != 6 || typ == 2 { // 2 = invalid
			continue
		}
		mac := r[8:14]
		if isZeroOrBroadcast(mac) {
			continue
		}
		ip := net.IP(append([]byte(nil), r[16:20]...))
		if ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
			continue
		}
		out = append(out, Neighbour{IP: ip.String(), MAC: FormatMAC(mac), IfIndex: binary.LittleEndian.Uint32(r[0:]), Dynamic: typ == 3})
	}
	return out, nil
}

func isZeroOrBroadcast(m []byte) bool {
	zero, bc := true, true
	for _, b := range m {
		if b != 0 {
			zero = false
		}
		if b != 0xff {
			bc = false
		}
	}
	return zero || bc
}

// FormatMAC formats a hardware address as AA:BB:CC:DD:EE:FF.
func FormatMAC(b []byte) string {
	p := make([]string, len(b))
	for i, x := range b {
		p[i] = fmt.Sprintf("%02X", x)
	}
	return strings.Join(p, ":")
}

// ResolveMAC sends an ARP request for ip (same subnet only) and returns its MAC.
// No admin rights needed. Blocks up to ~1-3 s when the host is absent.
func ResolveMAC(ip net.IP) (string, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return "", fmt.Errorf("not IPv4")
	}
	var dst uint32
	copy((*[4]byte)(unsafe.Pointer(&dst))[:], ip4)
	var mac [8]byte
	l := uint32(len(mac))
	if r, _, _ := procSendARP.Call(uintptr(dst), 0, uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&l))); r != 0 {
		return "", windows.Errno(r)
	}
	if l != 6 {
		return "", fmt.Errorf("no MAC")
	}
	return FormatMAC(mac[:6]), nil
}

// ---------- processes ----------

// ProcessInfo names a process.
type ProcessInfo struct {
	PID  uint32 `json:"pid"`
	Name string `json:"name"` // e.g. Discord.exe
	Path string `json:"path,omitempty"`
}

var procCache = struct {
	sync.Mutex
	m  map[uint32]ProcessInfo
	at time.Time
}{m: map[uint32]ProcessInfo{}}

// Process returns the executable of pid (cached; refreshed every 30 s).
func Process(pid uint32) ProcessInfo {
	switch pid {
	case 0:
		return ProcessInfo{PID: 0, Name: "System Idle"}
	case 4:
		return ProcessInfo{PID: 4, Name: "System"}
	}
	procCache.Lock()
	if time.Since(procCache.at) > 30*time.Second {
		procCache.m = map[uint32]ProcessInfo{}
		procCache.at = time.Now()
	}
	if p, ok := procCache.m[pid]; ok {
		procCache.Unlock()
		return p
	}
	procCache.Unlock()
	p := ProcessInfo{PID: pid}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err == nil {
		var buf [windows.MAX_LONG_PATH]uint16
		n := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
			p.Path = windows.UTF16ToString(buf[:n])
			p.Name = filepath.Base(p.Path)
		}
		windows.CloseHandle(h)
	}
	if p.Name == "" {
		p.Name = processNameFromSnapshot(pid)
	}
	if p.Name == "" {
		p.Name = fmt.Sprintf("PID %d", pid)
	}
	procCache.Lock()
	procCache.m[pid] = p
	procCache.Unlock()
	return p
}

func processNameFromSnapshot(pid uint32) string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err := windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == pid {
			return windows.UTF16ToString(e.ExeFile[:])
		}
	}
	return ""
}

// IcmpStatusText describes an IP Helper ICMP status code.
func IcmpStatusText(s uint32) string {
	switch s {
	case IPReqTimedOut:
		return "timed out"
	case IPDestHostUnreachable:
		return "host unreachable"
	case IPDestNetUnreachable:
		return "network unreachable"
	case IPTTLExpiredTransit:
		return "TTL expired (routing loop?)"
	case IPPacketTooBig:
		return "packet too big"
	}
	return fmt.Sprintf("ICMP error %d", s)
}
