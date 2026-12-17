package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/luvariox/network-warden/internal/win"
)

// Security regression tests for the dashboard server.

// simBrowser is the address of a simulated browser run by this same Windows user.
// httptest requests have no real socket, so the same-user check is stubbed for
// exactly this address; real connections (TestServerOverRealSocket,
// TestSameUserLoopbackPeerAllowed) still go through the real check.
const simBrowser = "127.0.0.1:1234"

func TestMain(m *testing.M) {
	real := localPeerIsMe
	localPeerIsMe = func(addr string, port int) bool { return addr == simBrowser || real(addr, port) }
	os.Exit(m.Run())
}

func TestUnknownLocalProgramRefused(t *testing.T) {
	e := newTestEngine(t)
	h := e.Handler(8642)
	r := httptest.NewRequest("GET", "http://127.0.0.1:8642/api/state", nil)
	r.Host = "127.0.0.1:8642"
	r.RemoteAddr = "127.0.0.1:2" // no such connection: owner can't be confirmed
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("unverified local program got %d", w.Code)
	}
}

func TestInternetAddressRefusedWithoutLAN(t *testing.T) {
	e := newTestEngine(t)
	h := e.Handler(8642)
	for _, ra := range []string{"192.0.2.1:1234", "8.8.8.8:5000", "[2001:db8::1]:5000", "192.168.1.5:5000"} {
		r := httptest.NewRequest("GET", "http://127.0.0.1:8642/api/state", nil)
		r.Host = "127.0.0.1:8642"
		r.RemoteAddr = ra
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("%s got %d", ra, w.Code)
		}
	}
}

func secReq(h http.Handler, method, path, body, cookie string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://127.0.0.1:8642"+path, strings.NewReader(body))
	r.RemoteAddr = simBrowser
	r.Host = "127.0.0.1:8642"
	if method != "GET" {
		r.Header.Set(csrfHeader, "1")
	}
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: "nw_session", Value: cookie})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func withPassword(t *testing.T, e *Engine, pw string) {
	t.Helper()
	c := e.Config()
	c.Dashboard.RequirePassword, c.Dashboard.PasswordHash = true, hashPassword(pw)
	if err := e.ApplyConfig(c, true); err != nil {
		t.Fatal(err)
	}
}

func TestEverySensitiveEndpointNeedsSignIn(t *testing.T) {
	e := newTestEngine(t)
	c := e.Config()
	c.Metrics = true
	e.ApplyConfig(c, true)
	withPassword(t, e, "s3cret-pass")
	h := e.Handler(8642)
	gets := []string{"/api/state", "/api/config", "/api/defaults", "/api/presets", "/api/catalogue", "/api/events", "/api/notes",
		"/api/history", "/api/heatmap", "/api/summary", "/api/report", "/api/evidence", "/api/export/measurements.csv",
		"/api/export/events.csv", "/api/networks", "/api/speed/history", "/api/traces", "/api/alerts/status", "/api/about",
		"/api/connections", "/api/firewall/apps", "/api/firewall/status", "/api/lan/dns", "/metrics"}
	for _, p := range gets {
		if w := secReq(h, "GET", p, "", ""); w.Code != 401 {
			t.Errorf("GET %s without sign-in: %d", p, w.Code)
		}
	}
	posts := []string{"/api/config", "/api/pause", "/api/run", "/api/preset", "/api/password", "/api/speed/start", "/api/trace", "/api/mtr",
		"/api/network", "/api/network/forget", "/api/alerts/test", "/api/open", "/api/helper/install", "/api/helper/uninstall",
		"/api/firewall/block", "/api/firewall/allow", "/api/firewall/remove", "/api/firewall/close", "/api/firewall/strict",
		"/api/firewall/confirm", "/api/firewall/restore", "/api/lan/device", "/api/lan/forget", "/api/lan/scan", "/api/router/test", "/api/logout"}
	for _, p := range posts {
		if w := secReq(h, "POST", p, "{}", ""); w.Code != 401 {
			t.Errorf("POST %s without sign-in: %d", p, w.Code)
		}
	}
	// the sign-in page itself and the static app stay reachable
	if w := secReq(h, "GET", "/api/auth", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"required":true`) {
		t.Fatalf("auth status %d %s", w.Code, w.Body)
	}
	if w := secReq(h, "GET", "/", "", ""); w.Code != 200 {
		t.Fatalf("index %d", w.Code)
	}
}

func TestLoginFlowAndThrottling(t *testing.T) {
	e := newTestEngine(t)
	withPassword(t, e, "s3cret-pass")
	h := e.Handler(8642)
	// a forged/guessed session cookie is useless
	if w := secReq(h, "GET", "/api/state", "", strings.Repeat("ab", 32)); w.Code != 401 {
		t.Fatalf("forged cookie: %d", w.Code)
	}
	for i := 0; i < 5; i++ {
		if w := secReq(h, "POST", "/api/login", `{"password":"guess"}`, ""); w.Code != 401 {
			t.Fatalf("wrong password %d: %d", i, w.Code)
		}
	}
	// 6th attempt is refused without even checking, even with the right password
	if w := secReq(h, "POST", "/api/login", `{"password":"s3cret-pass"}`, ""); w.Code != 429 {
		t.Fatalf("throttle: %d", w.Code)
	}
	// after the wait, the right password works and gives a working session
	h2 := e.Handler(8642) // fresh server state = the wait has passed
	w := secReq(h2, "POST", "/api/login", `{"password":"s3cret-pass"}`, "")
	if w.Code != 200 {
		t.Fatalf("login %d %s", w.Code, w.Body)
	}
	var sess *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "nw_session" {
			sess = c
		}
	}
	if sess == nil || !sess.HttpOnly || sess.SameSite != http.SameSiteStrictMode || len(sess.Value) < 64 {
		t.Fatalf("session cookie %+v", sess)
	}
	if w := secReq(h2, "GET", "/api/state", "", sess.Value); w.Code != 200 {
		t.Fatalf("with session: %d", w.Code)
	}
	if w := secReq(h2, "POST", "/api/logout", "{}", sess.Value); w.Code != 200 {
		t.Fatal("logout")
	}
	if w := secReq(h2, "GET", "/api/state", "", sess.Value); w.Code != 401 {
		t.Fatalf("session must end at logout: %d", w.Code)
	}
	if e.Config().Dashboard.PasswordHash == "" || !strings.HasPrefix(e.Config().Dashboard.PasswordHash, "pbkdf2$") {
		t.Fatal("hash format")
	}
}

func TestLoginWaitSchedule(t *testing.T) {
	now := time.Now()
	var f []time.Time
	for i := 0; i < 4; i++ {
		f = append(f, now.Add(-time.Second))
	}
	if loginWait(f, now) != 0 {
		t.Fatal("4 failures must not lock")
	}
	f = append(f, now)
	if w := loginWait(f, now); w < 29*time.Second || w > 30*time.Second {
		t.Fatalf("5 failures: %v", w)
	}
	for i := 0; i < 20; i++ {
		f = append(f, now)
	}
	if w := loginWait(f, now); w != 15*time.Minute {
		t.Fatalf("cap: %v", w)
	}
	old := []time.Time{now.Add(-20 * time.Minute), now.Add(-20 * time.Minute), now.Add(-20 * time.Minute), now.Add(-20 * time.Minute), now.Add(-20 * time.Minute)}
	if loginWait(old, now) != 0 {
		t.Fatal("old failures must expire")
	}
}

func TestPasswordFormats(t *testing.T) {
	h := hashPassword("pw-123456")
	if !strings.HasPrefix(h, "pbkdf2$310000$") || !checkPassword(h, "pw-123456") || checkPassword(h, "pw-1234567") {
		t.Fatal(h)
	}
	if hashPassword("same") == hashPassword("same") {
		t.Fatal("salt missing")
	}
	// v2-beta legacy format still accepted
	legacy := "00112233445566778899aabbccddeeff:" + "deadbeef"
	if checkPassword(legacy, "x") {
		t.Fatal("garbage hash accepted")
	}
	for _, bad := range []string{"", "pbkdf2$", "pbkdf2$1$00$00", "pbkdf2$99999999999$00$00", "pbkdf2$310000$zz$00"} {
		if checkPassword(bad, "") {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestLANRequestsWithForgedLocalHostNeedPassword(t *testing.T) {
	e := newTestEngine(t)
	withPassword(t, e, "s3cret-pass")
	c := e.Config()
	c.Dashboard.AllowLAN = true
	if err := e.ApplyConfig(c, true); err != nil {
		t.Fatal(err)
	}
	h := e.Handler(8642)
	r := httptest.NewRequest("GET", "http://127.0.0.1:8642/api/state", nil)
	r.Host = "127.0.0.1:8642" // a LAN attacker can send any Host header
	r.RemoteAddr = "192.168.1.66:50000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("LAN client got %d", w.Code)
	}
}

func TestRequestBodyLimit(t *testing.T) {
	e := newTestEngine(t)
	h := e.Handler(8642)
	big := `{"customName":"` + strings.Repeat("a", 5<<20) + `"}`
	if w := secReq(h, "POST", "/api/lan/device", big, ""); w.Code != 400 {
		t.Fatalf("5 MB body: %d", w.Code)
	}
}

func TestPathTraversalStatic(t *testing.T) {
	e := newTestEngine(t)
	h := e.Handler(8642)
	for _, p := range []string{"/../main.go", "/..%2fmain.go", "/assets/../../go.mod", "/%2e%2e/networkwarden.json"} {
		w := secReq(h, "GET", p, "", "")
		if strings.Contains(w.Body.String(), "package main") || strings.Contains(w.Body.String(), "module github.com") {
			t.Fatalf("%s leaked a file", p)
		}
	}
}

func TestOpenOnlyFixedTargets(t *testing.T) {
	e := newTestEngine(t)
	h := e.Handler(8642)
	for _, what := range []string{`"calc.exe"`, `"https://evil.example"`, `"C:\\Windows"`, `"file:///C:/"`} {
		if w := secReq(h, "POST", "/api/open", `{"what":`+what+`}`, ""); w.Code == 200 {
			t.Fatalf("opened %s", what)
		}
	}
}

func TestSameUserLoopbackPeerAllowed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	got := make(chan bool, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- false
			return
		}
		defer c.Close()
		got <- win.LocalPeerIsMe(c.RemoteAddr().String(), port)
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !<-got {
		t.Fatal("a connection from this same user was refused")
	}
	if win.LocalPeerIsMe("127.0.0.1:1", port) {
		t.Fatal("unknown connection must be refused")
	}
	if win.LocalPeerIsMe("garbage", port) {
		t.Fatal("bad address must be refused")
	}
}

func TestServerOverRealSocket(t *testing.T) {
	// end to end through a real loopback connection, so the same-user check runs
	e := newTestEngine(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: e.Handler(port)}
	go srv.Serve(ln)
	defer srv.Close()
	resp, err := http.Get("http://" + ln.Addr().String() + "/api/auth")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
}

func TestLANGuessingCannotLockOutThisPC(t *testing.T) {
	e := newTestEngine(t)
	withPassword(t, e, "s3cret-pass")
	c := e.Config()
	c.Dashboard.AllowLAN = true
	e.ApplyConfig(c, true)
	h := e.Handler(8642)
	login := func(remote, pw string) int {
		r := httptest.NewRequest("POST", "http://127.0.0.1:8642/api/login", strings.NewReader(`{"password":"`+pw+`"}`))
		r.Host = "127.0.0.1:8642"
		r.Header.Set(csrfHeader, "1")
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < 6; i++ {
		login("192.168.1.66:4000", "guess")
	}
	if code := login("192.168.1.66:4000", "s3cret-pass"); code != 429 {
		t.Fatalf("guessing device not throttled: %d", code)
	}
	if code := login("192.0.2.10:4000", "s3cret-pass"); code != 403 {
		t.Fatalf("internet address must be refused: %d", code)
	}
	// this PC isn't affected by the other device's guessing
	if code := login(simBrowser, "s3cret-pass"); code != 200 {
		t.Fatalf("owner locked out: %d", code)
	}
}
