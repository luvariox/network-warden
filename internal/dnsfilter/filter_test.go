package dnsfilter

import (
	"encoding/binary"
	"math/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

const sample = `# comment
! adblock comment
[Adblock Plus 2.0]
0.0.0.0 localhost
127.0.0.1 ads.example.com
0.0.0.0 tracker.example.net # inline comment
::1 ip6-localhost
||adnet.example.org^
||withoptions.example.org^$third-party
||path.example.org/banner^
@@||good.adnet.example.org^
plain.example.io
*.wild.example.io
/regex/
`

func TestRules(t *testing.T) {
	r := NewRules()
	if n := r.AddList("Test list", strings.NewReader(sample)); n != 4 {
		t.Fatalf("rules added: %d", n)
	}
	r.Block([]string{"https://Custom.Example.COM/path"})
	r.Allow([]string{"ok.custom.example.com"})
	for name, want := range map[string]bool{
		"ads.example.com": true, "sub.ads.example.com": false, // hosts entries are exact
		"ADS.example.com.": true, "tracker.example.net": true,
		"adnet.example.org": true, "x.y.adnet.example.org": true, "good.adnet.example.org": false, "a.good.adnet.example.org": false,
		"withoptions.example.org": false, "path.example.org": false,
		"plain.example.io": true, "wild.example.io": false,
		"custom.example.com": true, "deep.custom.example.com": true, "ok.custom.example.com": false,
		"localhost": false, "example.com": false, "": false,
	} {
		if got, _ := r.Match(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
	if _, list := r.Match("adnet.example.org"); list != "Test list" {
		t.Error("list name", list)
	}
	if _, list := r.Match("custom.example.com"); list != "Your block list" {
		t.Error("list name", list)
	}
	var nilRules *Rules
	if b, _ := nilRules.Match("ads.example.com"); b {
		t.Error("nil rules")
	}
}

func query(name string, qtype uint16) []byte {
	b := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, 1)
}

func TestParseAndBlockedReply(t *testing.T) {
	q, err := ParseQuery(query("Ads.Example.com", TypeA))
	if err != nil || q.Name != "ads.example.com" || q.Type != TypeA || q.ID != 0x1234 {
		t.Fatal(q, err)
	}
	for _, bad := range [][]byte{nil, make([]byte, 11), append(query("a.b", 1)[:12], 0xC0, 0x0C)} {
		if _, err := ParseQuery(bad); err == nil {
			t.Error("accepted bad packet", bad)
		}
	}
	resp := query("a.b", 1)
	resp[2] |= 0x80
	if _, err := ParseQuery(resp); err == nil {
		t.Error("accepted a response")
	}
	for qt, wantLen := range map[uint16]int{TypeA: 4, TypeAAAA: 16, TypeHTTPS: 0} {
		pkt := query("ads.example.com", qt)
		q, _ := ParseQuery(pkt)
		r := BlockedReply(pkt, q)
		if binary.BigEndian.Uint16(r) != 0x1234 || r[2]&0x80 == 0 || r[3]&0x0F != 0 {
			t.Fatalf("type %d header %x", qt, r[:4])
		}
		an := binary.BigEndian.Uint16(r[6:])
		if wantLen == 0 {
			if an != 0 || len(r) != q.End {
				t.Errorf("type %d: %d answers", qt, an)
			}
			continue
		}
		if an != 1 || int(binary.BigEndian.Uint16(r[len(r)-wantLen-2:])) != wantLen {
			t.Errorf("type %d answer", qt)
		}
		for _, c := range r[len(r)-wantLen:] {
			if c != 0 {
				t.Error("address not zero")
			}
		}
	}
}

// fakeUpstream answers every query with 1.2.3.4.
func fakeUpstream(t *testing.T) string {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			r := BlockedReply(buf[:n], q)
			r[2] &^= 0x04
			if q.Type == TypeA {
				copy(r[len(r)-4:], []byte{1, 2, 3, 4})
			}
			c.WriteTo(r, from)
		}
	}()
	warm(c.LocalAddr().String())
	return c.LocalAddr().String()
}

// warm sends a throwaway packet: some security software drops the first
// packet sent to a newly opened port.
func warm(addr string) {
	if c, err := net.Dial("udp", addr); err == nil {
		c.Write([]byte{0})
		c.Close()
		time.Sleep(50 * time.Millisecond)
	}
}

func ask(t *testing.T, addr string, pkt []byte, tcp bool) []byte {
	if tcp {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(pkt))), pkt...))
		var l [2]byte
		if _, err := c.Read(l[:]); err != nil {
			t.Fatal(err)
		}
		r := make([]byte, binary.BigEndian.Uint16(l[:]))
		n, _ := c.Read(r)
		return r[:n]
	}
	r, err := exchangeUDP(addr, pkt)
	if err != nil { // some security software drops the first packet of a new program; real DNS clients resend too
		r, err = exchangeUDP(addr, pkt)
	}
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestServer(t *testing.T) {
	rules := NewRules()
	rules.Block([]string{"blocked.test"})
	up := fakeUpstream(t)
	var mu sync.Mutex
	var seen []string
	s := &Server{Decide: rules.Match, Upstreams: func() []string { return []string{"127.0.0.1:1", up} }, // the first one is dead
		OnQuery: func(n string, b bool, l string) { mu.Lock(); seen = append(seen, n); mu.Unlock() }}
	if err := s.Listen([]string{"127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addr := s.Addr()
	warm(addr)
	r := ask(t, addr, query("www.allowed.test", TypeA), false)
	if binary.BigEndian.Uint16(r[6:]) != 1 || string(r[len(r)-4:]) != "\x01\x02\x03\x04" {
		t.Fatalf("forwarded answer %x", r)
	}
	r = ask(t, addr, query("ads.blocked.test", TypeA), false)
	if string(r[len(r)-4:]) != "\x00\x00\x00\x00" {
		t.Fatalf("blocked answer %x", r)
	}
	// TCP on the same port
	_, port, _ := net.SplitHostPort(addr)
	tcpAddr := "127.0.0.1:" + port
	if l := s.tcp[0].Addr().String(); l != tcpAddr {
		t.Skip("tcp got a different port:", l)
	}
	r = ask(t, tcpAddr, query("blocked.test", TypeAAAA), true)
	if binary.BigEndian.Uint16(r[6:]) != 1 || len(r) < 16 {
		t.Fatalf("tcp blocked answer %x", r)
	}
	if s.Blocked.Load() != 2 || len(seen) != int(s.Queries.Load()) || s.Queries.Load() < 3 {
		t.Errorf("queries %d blocked %d seen %v", s.Queries.Load(), s.Blocked.Load(), seen)
	}
	// with no working upstream the answer is SERVFAIL, not silence
	s.Upstreams = func() []string { return []string{"127.0.0.1:1"} }
	r = ask(t, addr, query("x.allowed.test", TypeA), false)
	if r[3]&0x0F != 2 {
		t.Errorf("rcode %d", r[3]&0x0F)
	}
}

// TestGarbageNeverPanics feeds random and truncated packets to the parser,
// the reply builder and the rule matcher.
func TestGarbageNeverPanics(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	r := NewRules()
	r.AddList("x", strings.NewReader("||a.b^\n0.0.0.0 c.d\n"))
	s := &Server{Decide: r.Match}
	good := query("ads.example.com", TypeAAAA)
	for i := 0; i < 200000; i++ {
		var b []byte
		if i%2 == 0 {
			b = make([]byte, rng.Intn(80))
			rng.Read(b)
		} else {
			b = append([]byte(nil), good[:rng.Intn(len(good)+1)]...)
			if len(b) > 0 {
				b[rng.Intn(len(b))] = byte(rng.Intn(256))
			}
		}
		if q, err := ParseQuery(b); err == nil {
			BlockedReply(b, q)
			servfail(b, q)
		}
		s.Answer(b, false)
		r.Match(string(b))
		parseLine(string(b))
	}
}
