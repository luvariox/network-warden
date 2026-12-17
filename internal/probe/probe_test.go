package probe

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestBuildAndParseDNS(t *testing.T) {
	q := BuildDNSQuery(0x1234, "www.example.com.", 1)
	if binary.BigEndian.Uint16(q) != 0x1234 || q[len(q)-3] != 1 {
		t.Fatalf("query %x", q)
	}
	// build a reply: header + question + one A answer with compression pointer
	reply := append([]byte{}, q...)
	reply[2], reply[3] = 0x81, 0x80 // response, rcode 0
	binary.BigEndian.PutUint16(reply[6:], 1)
	reply = append(reply, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 215, 14)
	r, err := ParseDNSReply(reply)
	if err != nil || len(r.IPs) != 1 || r.IPs[0].String() != "93.184.215.14" {
		t.Fatalf("parse %+v %v", r, err)
	}
}

func FuzzParseDNSReply(f *testing.F) {
	f.Add(BuildDNSQuery(1, "a.b", 1))
	f.Add([]byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0xC0, 0x0C})
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseDNSReply(b) // must never panic or loop
	})
}

func FuzzParseSTUN(f *testing.F) {
	f.Add(make([]byte, 20))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= 20 {
			parseSTUNMapped(b)
		}
	})
}

func TestParseSTUNXorMapped(t *testing.T) {
	msg := make([]byte, 20)
	binary.BigEndian.PutUint16(msg[0:], 0x0101)
	binary.BigEndian.PutUint32(msg[4:], 0x2112A442)
	attr := []byte{0x00, 0x20, 0x00, 0x08, 0x00, 0x01}
	p := make([]byte, 2)
	binary.BigEndian.PutUint16(p, 54321^0x2112)
	attr = append(attr, p...)
	ip := []byte{203, 0, 113, 7}
	for i := range ip {
		ip[i] ^= msg[4+i]
	}
	attr = append(attr, ip...)
	msg = append(msg, attr...)
	a := parseSTUNMapped(msg)
	if a == nil || a.IP.String() != "203.0.113.7" || a.Port != 54321 {
		t.Fatalf("mapped %v", a)
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		err  error
		want Kind
	}{
		{nil, KindOK},
		{&net.DNSError{Err: "no such host", Name: "x"}, KindDNS},
		{syscall.ECONNREFUSED, KindRefused},
		{syscall.ECONNRESET, KindReset},
		{io.EOF, KindReset},
		{os.ErrDeadlineExceeded, KindTimeout},
		{errors.New("wsarecv: An existing connection was forcibly closed by the remote host."), KindReset},
		{errors.New("x509: certificate signed by unknown authority"), KindCert},
	}
	for _, c := range cases {
		if got := Classify(c.err); got != c.want {
			t.Errorf("Classify(%v) = %q want %q", c.err, got, c.want)
		}
	}
}

func TestIsBogon(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "127.0.0.1", "10.1.2.3", "192.168.0.1", "100.64.1.1", "169.254.1.1"} {
		if !IsBogon(net.ParseIP(s)) {
			t.Errorf("%s should be bogon", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "157.240.1.35"} {
		if IsBogon(net.ParseIP(s)) {
			t.Errorf("%s is public", s)
		}
	}
}

func TestHTTPPhasesAgainstLocalServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != UserAgent {
			t.Errorf("user agent %q", r.Header.Get("User-Agent"))
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	r, err := HTTP(srv.URL+"/generate_204", 3*time.Second, HTTPOptions{})
	if err != nil || r.Status != 204 || r.TTFB <= 0 {
		t.Fatalf("http %+v %v", r, err)
	}
}

func TestTCPRefusedCountsAsAnswer(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if _, err := TCP(net.ParseIP("127.0.0.1"), port, time.Second, true); err != nil {
		t.Fatalf("refused should count as answer: %v", err)
	}
	if _, err := TCP(net.ParseIP("127.0.0.1"), port, time.Second, false); err == nil {
		t.Fatal("refused must fail when not allowed")
	}
}

func TestAppCheckTCPAndGrade(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	r := RunAppCheck(AppCheck{ID: "x", Name: "Local", Kind: "tcp", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}, time.Second)
	if r.Status != StatusOK {
		t.Fatalf("tcp app check %+v", r)
	}
	if g := grade(AppResult{Status: StatusOK, Ms: 2000}, AppCheck{SlowMs: 500}); g.Status != StatusSlow {
		t.Fatal("slow grading")
	}
}

func TestStatusPageParse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":{"indicator":"minor","description":"Partial outage"},
		"components":[{"name":"Voice","status":"partial_outage"},{"name":"API","status":"operational"},{"name":"Group","status":"major_outage","group":true}],
		"incidents":[{"name":"Voice connection issues","status":"investigating"}]}`))
	}))
	defer srv.Close()
	sp, err := FetchStatusPage(srv.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if sp.Indicator != "minor" || len(sp.Degraded) != 1 || sp.Degraded[0] != "Voice (partial outage)" || sp.Incident == "" {
		t.Fatalf("%+v", sp)
	}
}
