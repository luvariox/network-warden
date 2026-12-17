package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormMAC(t *testing.T) {
	for in, want := range map[string]string{
		"aa:bb:cc:dd:ee:ff": "AA:BB:CC:DD:EE:FF",
		"AA-BB-CC-DD-EE-FF": "AA:BB:CC:DD:EE:FF",
		"aabb.ccdd.eeff":    "AA:BB:CC:DD:EE:FF",
		"01:23:45:67:89:ab": "01:23:45:67:89:AB",
		"bad":               "",
		"":                  "",
	} {
		if got := normMAC(in); got != want {
			t.Errorf("normMAC(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRandomMAC(t *testing.T) {
	if !isRandomMAC("DA:A1:19:00:00:01") || !isRandomMAC("02:00:00:00:00:01") {
		t.Fatal("locally administered not detected")
	}
	if isRandomMAC("00:1A:2B:3C:4D:5E") || isRandomMAC("03:00:00:00:00:01") { // vendor / multicast
		t.Fatal("false positive")
	}
	if ouiLookup("DA:A1:19:00:00:01") != "" {
		t.Fatal("random MACs have no maker")
	}
	oui.Lock()
	oui.m = map[string]string{"001A2B": "Example Maker"}
	oui.Unlock()
	if ouiLookup("00-1a-2b-3c-4d-5e") != "Example Maker" {
		t.Fatal("maker lookup")
	}
}

func TestParseManuf(t *testing.T) {
	in := "# comment\n00:00:0C\tCisco\tCisco Systems, Inc\n00:1B:C5:00:00:00/36\tX\tSkip Me\nF4:F2:6D\tTp-LinkT\tTP-LINK TECHNOLOGIES CO.,LTD.\n"
	out := string(parseManuf(strings.NewReader(in)))
	m := parseCompactOUI([]byte(out))
	if m["00000C"] != "Cisco Systems" || m["F4F26D"] != "TP-LINK" || len(m) != 2 {
		t.Fatalf("%q", m)
	}
}

func TestParseNBStat(t *testing.T) {
	b := make([]byte, 57)
	b[56] = 2
	name := func(n string, suffix byte, flags uint16) []byte {
		r := []byte(n + strings.Repeat(" ", 15-len(n)))
		return append(r, suffix, byte(flags>>8), byte(flags))
	}
	b = append(b, name("WORKGROUP", 0x00, 0x8400)...) // group name: skipped
	b = append(b, name("OFFICE-PC", 0x00, 0x0400)...)
	if got := parseNBStat(b); got != "OFFICE-PC" {
		t.Fatalf("%q", got)
	}
	if parseNBStat(b[:20]) != "" {
		t.Fatal("short packet")
	}
}

func TestDnsmasqLine(t *testing.T) {
	line := "<30>Dec 17 08:30:01 dnsmasq[1234]: query[AAAA] www.youtube.com from 192.168.1.23"
	m := dnsmasqQuery.FindStringSubmatch(line)
	if m == nil || m[1] != "AAAA" || m[2] != "www.youtube.com" || m[3] != "192.168.1.23" {
		t.Fatalf("%q", m)
	}
	if dnsmasqQuery.MatchString("dnsmasq[1]: reply www.youtube.com is 1.2.3.4") {
		t.Fatal("replies are not queries")
	}
}

func TestGuessKindAndLabel(t *testing.T) {
	if guessKind("Galaxy-S24", "") != "phone" || guessKind("LGwebOSTV", "") != "tv" || guessKind("", "Espressif") != "iot" {
		t.Fatal("kinds")
	}
	if deviceLabel(&Device{MAC: "X", Random: true}) != "Phone or tablet (private address)" || deviceLabel(&Device{CustomName: "Mum's phone", Name: "x"}) != "Mum's phone" {
		t.Fatal("labels")
	}
}

func TestOpenWrtRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params []json.RawMessage `json:"params"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		var obj, method string
		json.Unmarshal(req.Params[1], &obj)
		json.Unmarshal(req.Params[2], &method)
		res := func(v any) {
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": []any{0, v}})
		}
		switch obj + "." + method {
		case "session.login":
			var a map[string]string
			json.Unmarshal(req.Params[3], &a)
			if a["password"] != "secret" {
				json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": []any{6}})
				return
			}
			res(map[string]string{"ubus_rpc_session": "abc"})
		case "system.board":
			res(map[string]string{"model": "GL.iNet GL-MT6000"})
		case "luci-rpc.getDHCPLeases":
			res(map[string]any{"dhcp_leases": []map[string]string{{"hostname": "pixel-8", "ipaddr": "192.168.1.50", "macaddr": "aa:bb:cc:00:00:01"}}})
		case "luci-rpc.getHostHints":
			res(map[string]any{"AA:BB:CC:00:00:02": map[string]any{"name": "nas", "ipaddrs": []string{"192.168.1.60"}}})
		case "iwinfo.devices":
			res(map[string]any{"devices": []string{"phy1-ap0"}})
		case "iwinfo.info":
			res(map[string]any{"frequency": 5180})
		case "iwinfo.assoclist":
			res(map[string]any{"results": []map[string]any{{"mac": "AA:BB:CC:00:00:01", "signal": -58}}})
		case "file.exec":
			res(map[string]any{"code": 0, "stdout": `{"columns":["family","mac","rx_bytes","tx_bytes"],"data":[[4,"aa:bb:cc:00:00:01",1000,50000]]}`})
		default:
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": []any{2}})
		}
	}))
	defer srv.Close()
	if _, err := openwrtRead(RouterPref{Address: srv.URL, Username: "nw", Password: "wrong"}); err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("wrong password: %v", err)
	}
	res, err := openwrtRead(RouterPref{Address: srv.URL, Username: "nw", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Model != "GL.iNet GL-MT6000" || !res.Traffic || len(res.Clients) != 2 {
		t.Fatalf("%+v", res)
	}
	for _, c := range res.Clients {
		if c.MAC == "AA:BB:CC:00:00:01" {
			if c.Name != "pixel-8" || !c.WiFi || c.Signal != -58 || c.Band != "5 GHz" || c.Tx != 1000 || c.Rx != 50000 {
				t.Fatalf("%+v", c)
			}
		}
	}
}

func TestOmadaRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/info":
			w.Write([]byte(`{"errorCode":0,"result":{"omadacId":"cid1","controllerVer":"5.14"}}`))
		case r.URL.Path == "/openapi/authorize/token":
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			if in["client_secret"] != "s3cret" {
				w.Write([]byte(`{"errorCode":-44106,"msg":"Invalid client"}`))
				return
			}
			w.Write([]byte(`{"errorCode":0,"result":{"accessToken":"tok"}}`))
		case strings.HasSuffix(r.URL.Path, "/sites"):
			w.Write([]byte(`{"errorCode":0,"result":{"data":[{"siteId":"s1"}]}}`))
		case strings.HasSuffix(r.URL.Path, "/clients"):
			if r.Header.Get("Authorization") != "AccessToken=tok" {
				w.WriteHeader(401)
				return
			}
			w.Write([]byte(`{"errorCode":0,"result":{"data":[{"mac":"AA-BB-CC-00-00-09","name":"AA-BB-CC-00-00-09","hostName":"iPad","ip":"192.168.0.9","wireless":true,"rssi":-61,"radioId":1,"trafficDown":123,"trafficUp":45}]}}`))
		}
	}))
	defer srv.Close()
	if _, err := omadaRead(RouterPref{Address: srv.URL, ClientID: "id", Password: "nope"}); err == nil {
		t.Fatal("bad secret accepted")
	}
	res, err := omadaRead(RouterPref{Address: srv.URL, ClientID: "id", Password: "s3cret"})
	if err != nil {
		t.Fatal(err)
	}
	c := res.Clients[0]
	if len(res.Clients) != 1 || c.Name != "iPad" || c.Band != "5 GHz" || c.Rx != 123 || !c.WiFi {
		t.Fatalf("%+v", res)
	}
}

func TestLanMergeJoinAndBaseline(t *testing.T) {
	e := newTestEngine(t)
	e.mu.Lock()
	e.net.Key = "AS1/test"
	e.mu.Unlock()
	// first full scan: devices recorded as known, no join events
	e.lanMerge(map[string]string{"192.168.1.10": "11:22:33:44:55:66"})
	e.lan.mu.Lock()
	d := e.lan.devices["11:22:33:44:55:66"]
	if d == nil || !d.Known || !e.lan.baselined {
		e.lan.mu.Unlock()
		t.Fatalf("baseline: %+v", d)
	}
	e.lan.mu.Unlock()
	// a new device after the baseline is reported
	e.lanMerge(map[string]string{"192.168.1.10": "11:22:33:44:55:66", "192.168.1.77": "DA:00:00:00:00:77"})
	e.lan.mu.Lock()
	nd := e.lan.devices["DA:00:00:00:00:77"]
	e.lan.mu.Unlock()
	if nd == nil || nd.Known || !nd.Random {
		t.Fatalf("join: %+v", nd)
	}
	found := false
	for _, ev := range e.events.Recent(20) {
		if strings.HasPrefix(ev.Title, "New device joined") {
			found = true
		}
	}
	if !found {
		t.Fatal("no join event")
	}
	// devices survive a reload from the database
	e.lanNetworkChanged()
	e.lanLoad("AS1/test")
	e.lan.mu.Lock()
	n := len(e.lan.devices)
	e.lan.mu.Unlock()
	if n != 2 {
		t.Fatalf("reloaded %d devices", n)
	}
}
