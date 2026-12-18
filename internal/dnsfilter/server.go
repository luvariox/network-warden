package dnsfilter

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Question is the first question of a DNS message.
type Question struct {
	Name  string
	Type  uint16
	End   int // offset just after the question
	ID    uint16
	Flags uint16
}

// DNS record types used here.
const (
	TypeA     = 1
	TypeAAAA  = 28
	TypeHTTPS = 65
)

var errBad = errors.New("not a DNS query")

// ParseQuery reads the header and first question of a query.
func ParseQuery(b []byte) (Question, error) {
	var q Question
	if len(b) < 12 {
		return q, errBad
	}
	q.ID = binary.BigEndian.Uint16(b[0:])
	q.Flags = binary.BigEndian.Uint16(b[2:])
	if q.Flags&0x8000 != 0 || binary.BigEndian.Uint16(b[4:]) == 0 { // a response, or no question
		return q, errBad
	}
	var labels []string
	i := 12
	for {
		if i >= len(b) {
			return q, errBad
		}
		l := int(b[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(b) { // compression isn't used in questions
			return q, errBad
		}
		labels = append(labels, string(b[i:i+l]))
		i += l
	}
	if i+4 > len(b) {
		return q, errBad
	}
	q.Name = strings.ToLower(strings.Join(labels, "."))
	q.Type = binary.BigEndian.Uint16(b[i:])
	q.End = i + 4
	return q, nil
}

// BlockedReply answers a blocked query: 0.0.0.0 or :: for address queries,
// an empty answer for anything else (so browsers don't find another way in).
func BlockedReply(query []byte, q Question) []byte {
	out := make([]byte, 0, q.End+28)
	out = append(out, query[:q.End]...)
	rd := q.Flags & 0x0100
	binary.BigEndian.PutUint16(out[2:], 0x8000|0x0400|rd|0x0080) // response, authoritative, RD copied, RA
	binary.BigEndian.PutUint16(out[4:], 1)
	binary.BigEndian.PutUint16(out[8:], 0)
	binary.BigEndian.PutUint16(out[10:], 0)
	var data []byte
	switch q.Type {
	case TypeA:
		data = make([]byte, 4)
	case TypeAAAA:
		data = make([]byte, 16)
	}
	if data == nil {
		binary.BigEndian.PutUint16(out[6:], 0)
		return out
	}
	binary.BigEndian.PutUint16(out[6:], 1)
	out = append(out, 0xC0, 0x0C) // the name in the question
	out = binary.BigEndian.AppendUint16(out, q.Type)
	out = binary.BigEndian.AppendUint16(out, 1)   // class IN
	out = binary.BigEndian.AppendUint32(out, 300) // TTL
	out = binary.BigEndian.AppendUint16(out, uint16(len(data)))
	return append(out, data...)
}

func servfail(query []byte, q Question) []byte {
	out := append([]byte(nil), query[:q.End]...)
	binary.BigEndian.PutUint16(out[2:], 0x8000|(q.Flags&0x0100)|0x0080|2)
	binary.BigEndian.PutUint16(out[4:], 1)
	for i := 6; i < 12; i++ {
		out[i] = 0
	}
	return out
}

// Server is the local DNS forwarder.
type Server struct {
	// Decide returns whether a name is blocked (and the list that blocks it).
	Decide func(name string) (bool, string)
	// Upstreams returns the DNS servers to ask ("ip" or "ip:port").
	Upstreams func() []string
	// OnQuery is told about every query (optional).
	OnQuery func(name string, blocked bool, list string)

	udp     []*net.UDPConn
	tcp     []*net.TCPListener
	wg      sync.WaitGroup
	closed  atomic.Bool
	best    atomic.Value // string: the upstream that answered last
	Queries atomic.Uint64
	Blocked atomic.Uint64
	Failed  atomic.Uint64
}

// Listen opens UDP and TCP port 53 (or the given port) on the addresses.
// It fails if any of them is taken, for example by another DNS filter.
func (s *Server) Listen(addrs []string) error {
	for _, a := range addrs {
		ua, err := net.ResolveUDPAddr("udp", a)
		if err != nil {
			s.Close()
			return err
		}
		u, err := net.ListenUDP("udp", ua)
		if err != nil {
			s.Close()
			return err
		}
		s.udp = append(s.udp, u)
		t, err := net.ListenTCP("tcp", (*net.TCPAddr)(ua))
		if err != nil {
			s.Close()
			return err
		}
		s.tcp = append(s.tcp, t)
	}
	for _, u := range s.udp {
		s.wg.Add(1)
		go s.serveUDP(u)
	}
	for _, t := range s.tcp {
		s.wg.Add(1)
		go s.serveTCP(t)
	}
	return nil
}

// Addr is the first UDP address being served (handy in tests).
func (s *Server) Addr() string {
	if len(s.udp) == 0 {
		return ""
	}
	return s.udp[0].LocalAddr().String()
}

// Close stops serving.
func (s *Server) Close() {
	s.closed.Store(true)
	for _, u := range s.udp {
		u.Close()
	}
	for _, t := range s.tcp {
		t.Close()
	}
	s.wg.Wait()
}

// maxInFlight caps how many lookups are answered at once, so a flood from a
// local program can't use up memory.
const maxInFlight = 512

func (s *Server) serveUDP(u *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	sem := make(chan struct{}, maxInFlight)
	for {
		n, from, err := u.ReadFromUDP(buf)
		if err != nil {
			if s.closed.Load() {
				return
			}
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		select {
		case sem <- struct{}{}:
		default:
			continue // too busy: the asker will retry
		}
		go func() {
			defer func() { <-sem }()
			if r := s.Answer(pkt, false); r != nil {
				u.WriteToUDP(r, from)
			}
		}()
	}
}

func (s *Server) serveTCP(t *net.TCPListener) {
	defer s.wg.Done()
	sem := make(chan struct{}, 64)
	for {
		c, err := t.Accept()
		if err != nil {
			if s.closed.Load() {
				return
			}
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			defer c.Close()
			for {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				pkt := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, pkt); err != nil {
					return
				}
				r := s.Answer(pkt, true)
				if r == nil {
					return
				}
				c.Write(binary.BigEndian.AppendUint16(nil, uint16(len(r))))
				c.Write(r)
			}
		}()
	}
}

// Answer handles one query and returns the reply (nil to drop it).
func (s *Server) Answer(pkt []byte, viaTCP bool) []byte {
	q, err := ParseQuery(pkt)
	if err != nil {
		return nil
	}
	s.Queries.Add(1)
	blocked, list := false, ""
	if s.Decide != nil {
		blocked, list = s.Decide(q.Name)
	}
	if s.OnQuery != nil {
		s.OnQuery(q.Name, blocked, list)
	}
	if blocked {
		s.Blocked.Add(1)
		return BlockedReply(pkt, q)
	}
	if r := s.forward(pkt, viaTCP); r != nil {
		return r
	}
	s.Failed.Add(1)
	return servfail(pkt, q)
}

func (s *Server) forward(pkt []byte, viaTCP bool) []byte {
	var ups []string
	if s.Upstreams != nil {
		ups = s.Upstreams()
	}
	if len(ups) == 0 {
		return nil
	}
	// the server that answered last goes first
	if best, _ := s.best.Load().(string); best != "" {
		for i, u := range ups {
			if u == best && i > 0 {
				ups = append([]string{best}, append(append([]string{}, ups[:i]...), ups[i+1:]...)...)
				break
			}
		}
	}
	type result struct {
		up string
		r  []byte
	}
	got := make(chan result, len(ups))
	ask := func(up string) {
		addr := up
		if _, _, err := net.SplitHostPort(up); err != nil {
			addr = net.JoinHostPort(up, "53")
		}
		var r []byte
		var err error
		if !viaTCP {
			r, err = exchangeUDP(addr, pkt)
			if err == nil && len(r) > 2 && r[2]&0x02 != 0 { // truncated: ask again over TCP
				r, err = exchangeTCP(addr, pkt)
			}
		} else {
			r, err = exchangeTCP(addr, pkt)
		}
		if err != nil || len(r) < 12 || r[0] != pkt[0] || r[1] != pkt[1] {
			r = nil
		}
		got <- result{up, r}
	}
	// ask the first server; if it hasn't answered after a moment (or failed), the next one too
	next, pending := 0, 0
	deadline := time.After(4 * time.Second)
	for {
		if next < len(ups) {
			go ask(ups[next])
			next++
			pending++
		}
		var stagger <-chan time.Time
		if next < len(ups) {
			stagger = time.After(600 * time.Millisecond)
		}
		select {
		case res := <-got:
			pending--
			if res.r != nil {
				s.best.Store(res.up)
				return res.r
			}
			if pending == 0 && next >= len(ups) {
				return nil
			}
		case <-stagger:
		case <-deadline:
			return nil
		}
	}
}

func exchangeUDP(addr string, pkt []byte) ([]byte, error) {
	c, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	if _, err := c.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 2 && buf[0] == pkt[0] && buf[1] == pkt[1] {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

func exchangeTCP(addr string, pkt []byte) ([]byte, error) {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(pkt))), pkt...)); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	r := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err = io.ReadFull(c, r)
	return r, err
}
