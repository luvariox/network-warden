// Package probe contains the individual network measurements: TCP connect, UDP
// (STUN), DNS over UDP and HTTPS, TLS handshakes and timed HTTP requests.
// Each probe returns timing plus a short, human-readable reason on failure.
package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// UserAgent is sent with every HTTP request.
var UserAgent = "NetworkWarden/2.0 (+https://github.com/luvariox/network-warden)"

// ---------- error classification ----------

// Kind classifies a failure so the diagnosis can tell blocking from outages.
type Kind string

const (
	KindOK       Kind = ""
	KindTimeout  Kind = "timeout"
	KindRefused  Kind = "refused"
	KindReset    Kind = "reset"    // connection reset/closed mid-way (typical of filtering)
	KindDNS      Kind = "dns"      // name didn't resolve
	KindCert     Kind = "cert"     // TLS certificate invalid (interception or captive portal)
	KindUnreach  Kind = "unreach"  // no route / network unreachable
	KindHTTP     Kind = "http"     // unexpected HTTP status
	KindProtocol Kind = "protocol" // garbage reply
	KindOther    Kind = "other"
)

// Classify maps a Go network error to a Kind.
func Classify(err error) Kind {
	if err == nil {
		return KindOK
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return KindTimeout
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return KindTimeout
		}
		return KindDNS
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return KindCert
	}
	s := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(s, "refused") || strings.Contains(s, "actively refused"):
		return KindRefused
	case errors.Is(err, syscall.ECONNRESET) || strings.Contains(s, "reset") || strings.Contains(s, "forcibly closed") ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(s, "eof"):
		return KindReset
	case strings.Contains(s, "certificate") || strings.Contains(s, "x509"):
		return KindCert
	case strings.Contains(s, "unreachable") || strings.Contains(s, "no route"):
		return KindUnreach
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline") || strings.Contains(s, "did not properly respond"):
		return KindTimeout
	}
	return KindOther
}

// Describe gives a short plain-English reason for a failure kind.
func Describe(k Kind) string {
	switch k {
	case KindTimeout:
		return "no answer (timed out)"
	case KindRefused:
		return "connection refused"
	case KindReset:
		return "connection cut off"
	case KindDNS:
		return "name could not be looked up"
	case KindCert:
		return "security certificate is wrong (traffic intercepted or login page)"
	case KindUnreach:
		return "network unreachable"
	case KindHTTP:
		return "unexpected reply"
	case KindProtocol:
		return "invalid reply"
	}
	return "failed"
}

// ShortErr trims Go's verbose network errors.
// NameNotFound reports a lookup that failed because the name doesn't exist
// (as opposed to DNS being slow or unreachable).
func NameNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func ShortErr(err error) string {
	if err == nil {
		return ""
	}
	if k := Classify(err); k != KindOther {
		return Describe(k)
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 && len(s)-i < 80 {
		return s[i+2:]
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// ---------- TCP ----------

// TCP measures the time to open a TCP connection. A refusal (RST) still proves the
// host answered, so it counts as a valid round trip when allowRefused is set.
func TCP(ip net.IP, port int, timeout time.Duration, allowRefused bool) (time.Duration, error) {
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	c, err := d.Dial("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	el := time.Since(start)
	if err != nil {
		if allowRefused && Classify(err) == KindRefused && el < timeout {
			return el, nil
		}
		return 0, err
	}
	c.Close()
	return el, nil
}

// ---------- TLS ----------

// TLSResult is the outcome of a TLS handshake.
type TLSResult struct {
	Connect   time.Duration `json:"connectMs"`
	Handshake time.Duration `json:"handshakeMs"`
	Version   string        `json:"version,omitempty"`
	Issuer    string        `json:"issuer,omitempty"`
	Kind      Kind          `json:"kind,omitempty"`
	Err       string        `json:"err,omitempty"`
}

// TLS connects to ip:port and performs a TLS handshake with the given SNI.
// When verify is false certificate errors are ignored (used for control tests).
func TLS(ip net.IP, port int, sni string, verify bool, timeout time.Duration) TLSResult {
	var r TLSResult
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	raw, err := d.Dial("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		r.Kind, r.Err = Classify(err), ShortErr(err)
		return r
	}
	r.Connect = time.Since(start)
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(timeout))
	cfg := &tls.Config{ServerName: sni, InsecureSkipVerify: !verify, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	c := tls.Client(raw, cfg)
	hs := time.Now()
	if err := c.Handshake(); err != nil {
		r.Kind, r.Err = Classify(err), ShortErr(err)
		if r.Kind == KindOther {
			r.Kind = KindProtocol
		}
		return r
	}
	r.Handshake = time.Since(hs)
	st := c.ConnectionState()
	r.Version = tls.VersionName(st.Version)
	if len(st.PeerCertificates) > 0 {
		r.Issuer = st.PeerCertificates[0].Issuer.CommonName
	}
	return r
}

// ---------- UDP: STUN binding request ----------

// STUNResult is one STUN exchange.
type STUNResult struct {
	RTT    time.Duration
	Mapped *net.UDPAddr
}

// STUN sends binding requests to server ("host:port") and returns RTT and the
// public address the server saw. Used both for NAT detection and as a UDP ping.
func STUN(conn *net.UDPConn, server string, timeout time.Duration) (STUNResult, error) {
	raddr, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return STUNResult{}, err
	}
	return STUNAddr(conn, raddr, timeout)
}

// STUNAddr is STUN with a resolved address.
func STUNAddr(conn *net.UDPConn, raddr *net.UDPAddr, timeout time.Duration) (STUNResult, error) {
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:], 0x0001)
	binary.BigEndian.PutUint32(req[4:], 0x2112A442)
	rand.Read(req[8:20])
	buf := make([]byte, 1024)
	start := time.Now()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.WriteToUDP(req, raddr); err != nil {
		return STUNResult{}, err
	}
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return STUNResult{}, err
		}
		if n < 20 || string(buf[8:20]) != string(req[8:20]) {
			continue
		}
		res := STUNResult{RTT: time.Since(start)}
		res.Mapped = parseSTUNMapped(buf[:n])
		return res, nil
	}
}

func parseSTUNMapped(msg []byte) *net.UDPAddr {
	off := 20
	for off+4 <= len(msg) {
		typ := binary.BigEndian.Uint16(msg[off:])
		l := int(binary.BigEndian.Uint16(msg[off+2:]))
		v := msg[off+4:]
		if len(v) < l {
			return nil
		}
		v = v[:l]
		if (typ == 0x0020 || typ == 0x0001) && l >= 8 && v[1] == 1 {
			p := binary.BigEndian.Uint16(v[2:])
			ip := net.IP(append([]byte(nil), v[4:8]...))
			if typ == 0x0020 {
				p ^= 0x2112
				for i := 0; i < 4; i++ {
					ip[i] ^= msg[4+i]
				}
			}
			return &net.UDPAddr{IP: ip, Port: int(p)}
		}
		off += 4 + (l+3)&^3
	}
	return nil
}

// UDPBurst sends count STUN requests to a server and reports loss and RTTs. It is
// how voice/video health is measured: those apps use UDP, which can be blocked or
// throttled while ordinary web traffic is fine.
func UDPBurst(server string, count int, gap, timeout time.Duration) (rtts []time.Duration, lost int, err error) {
	raddr, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return nil, count, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return nil, count, err
	}
	defer conn.Close()
	for i := 0; i < count; i++ {
		r, err := STUNAddr(conn, raddr, timeout)
		if err != nil {
			lost++
		} else {
			rtts = append(rtts, r.RTT)
		}
		if i+1 < count {
			time.Sleep(gap)
		}
	}
	return rtts, lost, nil
}

// ---------- DNS over UDP ----------

func randUint16() uint16 {
	var b [2]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

// BuildDNSQuery builds a recursive query for name/qtype.
func BuildDNSQuery(id uint16, name string, qtype uint16) []byte {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			continue
		}
		if len(label) > 63 {
			label = label[:63]
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return b
}

func skipDNSName(msg []byte, off int) (int, error) {
	for hops := 0; hops < 128; hops++ {
		if off >= len(msg) {
			return 0, errors.New("short")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0:
			if off+2 > len(msg) {
				return 0, errors.New("short")
			}
			return off + 2, nil
		default:
			off += 1 + l
		}
	}
	return 0, errors.New("name too long")
}

// DNSResult is a parsed DNS reply.
type DNSResult struct {
	RTT   time.Duration
	Rcode int
	IPs   []net.IP
}

// ParseDNSReply extracts rcode and A/AAAA answers from a reply.
func ParseDNSReply(msg []byte) (DNSResult, error) {
	var res DNSResult
	if len(msg) < 12 {
		return res, errors.New("short reply")
	}
	res.Rcode = int(msg[3] & 0x0F)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = skipDNSName(msg, off); err != nil {
			return res, nil
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		if off, err = skipDNSName(msg, off); err != nil || off+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[off:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdlen > len(msg) {
			break
		}
		switch {
		case typ == 1 && rdlen == 4:
			res.IPs = append(res.IPs, net.IP(append([]byte(nil), msg[off:off+4]...)))
		case typ == 28 && rdlen == 16:
			res.IPs = append(res.IPs, net.IP(append([]byte(nil), msg[off:off+16]...)))
		}
		off += rdlen
	}
	return res, nil
}

// DNS sends one query (qtype 1 = A, 28 = AAAA) to server over UDP, timing the
// server itself (not the Windows cache).
func DNS(server, name string, qtype uint16, timeout time.Duration) (DNSResult, error) {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(server, "53"), timeout)
	if err != nil {
		return DNSResult{}, err
	}
	defer conn.Close()
	id := randUint16()
	q := BuildDNSQuery(id, name, qtype)
	conn.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := conn.Write(q); err != nil {
		return DNSResult{}, err
	}
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return DNSResult{}, err
		}
		if n < 12 || binary.BigEndian.Uint16(buf[0:]) != id {
			continue
		}
		res, perr := ParseDNSReply(buf[:n])
		res.RTT = time.Since(start)
		return res, perr
	}
}

// DNSNames are popular names used for resolver tests (rotated).
var DNSNames = []string{"www.google.com", "www.facebook.com", "www.youtube.com", "www.microsoft.com", "www.cloudflare.com", "www.wikipedia.org", "www.amazon.com", "www.apple.com"}

// RandomLabel returns n random lowercase letters/digits.
func RandomLabel(n int) string {
	const a = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		v, _ := rand.Int(rand.Reader, big.NewInt(int64(len(a))))
		b[i] = a[v.Int64()]
	}
	return string(b)
}

// ---------- DNS over HTTPS (trusted reference answers) ----------

var dohEndpoints = []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/resolve"}

var dohClient = &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{Proxy: nil, TLSHandshakeTimeout: 5 * time.Second, MaxIdleConns: 4, IdleConnTimeout: 60 * time.Second}}

// DoH resolves name through DNS-over-HTTPS (Cloudflare, then Google), giving an
// answer the local network cannot tamper with. qtype "A" or "AAAA".
func DoH(name, qtype string) (DNSResult, error) {
	var lastErr error
	for _, ep := range dohEndpoints {
		start := time.Now()
		req, _ := http.NewRequest("GET", ep+"?name="+url.QueryEscape(name)+"&type="+qtype, nil)
		req.Header.Set("Accept", "application/dns-json")
		resp, err := dohClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		var body struct {
			Status int `json:"Status"`
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			} `json:"Answer"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body)
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		res := DNSResult{RTT: time.Since(start), Rcode: body.Status}
		for _, a := range body.Answer {
			if a.Type == 1 || a.Type == 28 {
				if ip := net.ParseIP(a.Data); ip != nil {
					res.IPs = append(res.IPs, ip)
				}
			}
		}
		return res, nil
	}
	return DNSResult{}, lastErr
}

// ---------- HTTP(S) with phase timing ----------

// HTTPResult holds the phases of one HTTP request.
type HTTPResult struct {
	Total   time.Duration
	DNS     time.Duration
	Connect time.Duration
	TLS     time.Duration
	TTFB    time.Duration
	Status  int
	Bytes   int64
	Body    []byte // first bytes of the body, when requested
	Kind    Kind
}

var httpTransport = &http.Transport{
	Proxy:               nil,
	DisableKeepAlives:   true,
	TLSHandshakeTimeout: 8 * time.Second,
	TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	ForceAttemptHTTP2:   false,
}

// HTTPOptions tweak an HTTP probe.
type HTTPOptions struct {
	DialIP   net.IP // connect to this IP instead of resolving (SNI/Host stay the same)
	MaxBody  int64  // bytes to read (default 64 KiB)
	KeepBody int    // bytes of body to return (for block-page detection)
	Method   string
}

// HTTP fetches url and times DNS, connect, TLS and first byte.
func HTTP(rawurl string, timeout time.Duration, o HTTPOptions) (HTTPResult, error) {
	var r HTTPResult
	var dnsStart, conStart, tlsStart time.Time
	tr := &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone:           func(httptrace.DNSDoneInfo) { r.DNS = time.Since(dnsStart) },
		ConnectStart:      func(string, string) { conStart = time.Now() },
		ConnectDone:       func(string, string, error) { r.Connect = time.Since(conStart) },
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone:  func(tls.ConnectionState, error) { r.TLS = time.Since(tlsStart) },
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	method := o.Method
	if method == "" {
		method = "GET"
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, tr), method, rawurl, nil)
	if err != nil {
		return r, err
	}
	req.Header.Set("User-Agent", UserAgent)
	transport := httpTransport
	if o.DialIP != nil {
		ip := o.DialIP
		t := httpTransport.Clone()
		t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, p, _ := net.SplitHostPort(addr)
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
		}
		transport = t
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		r.Kind = Classify(err)
		return r, err
	}
	r.TTFB = time.Since(start)
	max := o.MaxBody
	if max == 0 {
		max = 64 << 10
	}
	if o.KeepBody > 0 {
		buf := make([]byte, o.KeepBody)
		n, _ := io.ReadFull(io.LimitReader(resp.Body, int64(o.KeepBody)), buf)
		r.Body = buf[:n]
		r.Bytes = int64(n)
	}
	m, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, max))
	r.Bytes += m
	resp.Body.Close()
	r.Total = time.Since(start)
	r.Status = resp.StatusCode
	return r, nil
}

// ---------- Cloudflare trace: public IP and serving edge ----------

// CFTrace is what Cloudflare's /cdn-cgi/trace reports about us.
type CFTrace struct {
	IP   string `json:"ip"`
	Colo string `json:"colo"`
	Loc  string `json:"loc"`
	Warp string `json:"warp"`
}

// Trace fetches a Cloudflare trace endpoint.
func Trace(u string, timeout time.Duration) (CFTrace, error) {
	var t CFTrace
	client := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	resp, err := client.Get(u)
	if err != nil {
		return t, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			t.IP = v
		case "colo":
			t.Colo = v
		case "loc":
			t.Loc = v
		case "warp":
			t.Warp = v
		}
	}
	if t.IP == "" {
		return t, errors.New("no ip in trace")
	}
	return t, nil
}

// ---------- NAT behaviour ----------

// NATInfo describes how this network translates addresses.
type NATInfo struct {
	Checked   bool   `json:"checked"`
	Type      string `json:"type"`
	Detail    string `json:"detail"`
	MappedIP  string `json:"mappedIp"`
	CGNAT     string `json:"cgnat"` // yes | possible | no | unknown
	CGNATNote string `json:"cgnatNote"`
}

// CGNATNet is the shared carrier-grade NAT range 100.64.0.0/10.
var CGNATNet = &net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)}

// DetectNAT compares the public address two STUN servers see from one socket.
func DetectNAT(localIPs []string) NATInfo {
	n := NATInfo{Checked: true, CGNAT: "unknown"}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		n.Type, n.Detail = "unknown", err.Error()
		return n
	}
	defer conn.Close()
	a, err1 := STUN(conn, "stun.l.google.com:19302", 2*time.Second)
	b, err2 := STUN(conn, "stun.cloudflare.com:3478", 2*time.Second)
	switch {
	case err1 != nil && err2 != nil:
		n.Type = "UDP blocked?"
		n.Detail = "No STUN reply over UDP. Voice/video calls and games may fall back to slower relays or fail."
		return n
	case err1 != nil || a.Mapped == nil:
		if b.Mapped != nil {
			n.MappedIP = b.Mapped.IP.String()
		}
		n.Type = "Unknown (one STUN server answered)"
		return n
	case err2 != nil || b.Mapped == nil:
		n.MappedIP = a.Mapped.IP.String()
		n.Type = "Unknown (one STUN server answered)"
		return n
	}
	n.MappedIP = a.Mapped.IP.String()
	for _, l := range localIPs {
		if l == n.MappedIP {
			n.Type = "No NAT (public IP on this PC)"
			n.Detail = "Best case for gaming and calls."
			return n
		}
	}
	if a.Mapped.IP.Equal(b.Mapped.IP) && a.Mapped.Port == b.Mapped.Port {
		n.Type = "Cone NAT (endpoint-independent)"
		n.Detail = "Good: peer-to-peer calls, voice chat and game matchmaking should connect directly."
	} else {
		n.Type = "Symmetric NAT"
		n.Detail = "Peer-to-peer (game hosting, some voice chat, torrents) may struggle and use relays — higher latency."
	}
	if CGNATNet.Contains(a.Mapped.IP) {
		n.CGNAT = "yes"
	}
	return n
}

// IsBogon reports addresses that should never be the answer for a public website
// (private, loopback, unspecified, CGNAT, link-local) — a sign of DNS tampering.
func IsBogon(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || CGNATNet.Contains(ip) || ip.IsMulticast()
}

// FmtDur formats a duration as milliseconds.
func FmtDur(d time.Duration) string {
	if d <= 0 {
		return "–"
	}
	return fmt.Sprintf("%.0fms", float64(d.Microseconds())/1000)
}

// Ms converts a duration to float milliseconds.
func Ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
