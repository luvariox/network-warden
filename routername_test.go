package main

import (
	"os"
	"testing"

	"github.com/luvariox/network-warden/internal/win"
)

func TestDeviceDisplayName(t *testing.T) {
	for _, c := range []struct {
		d    upnpDevice
		want string
	}{
		{upnpDevice{Manufacturer: "TP-Link Technologies Co., Ltd.", ModelName: "Archer C6", ModelNumber: "3.0"}, "TP-Link Archer C6 3.0"},
		{upnpDevice{Manufacturer: "ASUSTeK Computer Inc.", ModelName: "RT-AX55", ModelNumber: "RT-AX55"}, "ASUSTeK Computer RT-AX55"},
		{upnpDevice{Manufacturer: "Huawei", ModelName: "Huawei HG8145V5"}, "Huawei HG8145V5"},
		{upnpDevice{Manufacturer: "Tenda", ModelName: "InternetGatewayDevice", FriendlyName: "Tenda AC10"}, "Tenda AC10"},
		{upnpDevice{Manufacturer: "Xiaomi", ModelName: "router"}, "Xiaomi router"},
		{upnpDevice{}, ""},
	} {
		if got := deviceDisplayName(c.d); got != c.want {
			t.Errorf("%+v: got %q want %q", c.d, got, c.want)
		}
	}
	if h := ssdpHeader("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.0.1:1900/desc.xml\r\nST: x\r\n", "location"); h != "http://192.168.0.1:1900/desc.xml" {
		t.Fatal(h)
	}
}

// TestRouterModelLive asks this PC's router for its name (NW_LIVE_ROUTER=1).
func TestRouterModelLive(t *testing.T) {
	if os.Getenv("NW_LIVE_ROUTER") == "" {
		t.Skip("set NW_LIVE_ROUTER=1")
	}
	gw := win.ReadAdapter().Gateway
	t.Logf("router says: %q", routerModel(gw))
}

func TestShortMaker(t *testing.T) {
	for in, want := range map[string]string{
		"Shenzhen Cudy Technology Co., Ltd.": "Cudy",
		"TP-LINK TECHNOLOGIES CO.,LTD.":      "TP-LINK",
		"Huawei Technologies Co.,Ltd":        "Huawei",
		"Shenzhen":                           "Shenzhen",
		"Apple, Inc.":                        "Apple",
	} {
		if got := shortMaker(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

// TestRouterBrandLive names this PC's router from the downloaded maker list (NW_OUI=<manuf file>).
func TestRouterBrandLive(t *testing.T) {
	p := os.Getenv("NW_OUI")
	if p == "" {
		t.Skip("set NW_OUI to a downloaded manuf file")
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	oui.Lock()
	oui.m, oui.loaded = parseCompactOUI(parseManuf(f)), true
	oui.Unlock()
	mac := gatewayMAC(win.ReadAdapter().Gateway)
	name := NetworkDisplayName("Dot Internet", "", mac, vendorFor(mac)+" router", false)
	t.Logf("network name: %q", name)
}
