package win

// Wi-Fi details through the Native Wifi API (wlanapi.dll). No admin rights needed,
// but on Windows 11 24H2 and later the connection/BSS calls return ACCESS_DENIED
// unless "Let desktop apps access your location" is on.

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modWlan                  = windows.NewLazySystemDLL("wlanapi.dll")
	procWlanOpenHandle       = modWlan.NewProc("WlanOpenHandle")
	procWlanCloseHandle      = modWlan.NewProc("WlanCloseHandle")
	procWlanEnumInterfaces   = modWlan.NewProc("WlanEnumInterfaces")
	procWlanQueryInterface   = modWlan.NewProc("WlanQueryInterface")
	procWlanGetNetworkBssLst = modWlan.NewProc("WlanGetNetworkBssList")
	procWlanFreeMemory       = modWlan.NewProc("WlanFreeMemory")
	procWlanScan             = modWlan.NewProc("WlanScan")
)

const (
	wlanOpCurrentConnection = 7
	wlanOpChannelNumber     = 8
	wlanOpRSSI              = 0x10000102
	wlanStateConnected      = 1
)

// ErrLocationBlocked means Windows refused Wi-Fi details because location access is off.
var ErrLocationBlocked = errors.New("windows location access is off")

type wlanInterfaceInfo struct {
	Guid        windows.GUID
	Description [256]uint16
	State       uint32
}

type dot11SSID struct {
	Len  uint32
	SSID [32]byte
}

type wlanAssociationAttributes struct {
	SSID          dot11SSID
	BssType       uint32
	Bssid         [6]byte
	PhyType       uint32
	PhyIndex      uint32
	SignalQuality uint32
	RxRate        uint32
	TxRate        uint32
}

type wlanSecurityAttributes struct {
	SecurityEnabled int32
	OneXEnabled     int32
	AuthAlgorithm   uint32
	CipherAlgorithm uint32
}

type wlanConnectionAttributes struct {
	State          uint32
	ConnectionMode uint32
	ProfileName    [256]uint16
	Assoc          wlanAssociationAttributes
	Security       wlanSecurityAttributes
}

// wlanBssEntry mirrors WLAN_BSS_ENTRY (360 bytes on x64).
type wlanBssEntry struct {
	SSID            dot11SSID
	PhyID           uint32
	Bssid           [6]byte
	BssType         uint32
	PhyType         uint32
	Rssi            int32
	LinkQuality     uint32
	InRegDomain     uint8
	BeaconPeriod    uint16
	Timestamp       uint64
	HostTimestamp   uint64
	Capability      uint16
	ChCenterFreqKHz uint32
	RateSetLen      uint32
	RateSet         [126]uint16
	IeOffset        uint32
	IeSize          uint32
}

// WiFiInfo describes the current Wi-Fi connection.
type WiFiInfo struct {
	Present         bool     `json:"present"`   // a Wi-Fi adapter exists
	Connected       bool     `json:"connected"` // associated to an access point
	LocationBlocked bool     `json:"locationBlocked"`
	Interface       string   `json:"interface"`
	SSID            string   `json:"ssid"`
	BSSID           string   `json:"bssid"`
	Profile         string   `json:"profile"`
	SignalPct       int      `json:"signalPct"` // 0-100 (Windows "signal quality")
	RSSI            int      `json:"rssi"`      // dBm, 0 if unknown
	Channel         int      `json:"channel"`
	BandGHz         float64  `json:"bandGHz"`
	PHY             string   `json:"phy"` // 802.11n / ac / ax / be ...
	RxMbps          float64  `json:"rxMbps"`
	TxMbps          float64  `json:"txMbps"`
	Security        string   `json:"security"`
	WidthMHz        int      `json:"widthMHz,omitempty"`
	Center          int      `json:"center,omitempty"`
	Neighbours      []WiFiAP `json:"neighbours,omitempty"` // every access point in the last scan, including this PC's (Mine)
}

// WiFiAP is a nearby access point (for channel crowding).
type WiFiAP struct {
	SSID      string  `json:"ssid"`
	BSSID     string  `json:"bssid"`
	RSSI      int     `json:"rssi"`
	SignalPct int     `json:"signalPct"`
	Channel   int     `json:"channel"` // primary channel
	BandGHz   float64 `json:"bandGHz"`
	WidthMHz  int     `json:"widthMHz"`         // 20, 40, 80 or 160
	Center    int     `json:"center,omitempty"` // centre channel of a 40/80/160 MHz channel
	PHY       string  `json:"phy,omitempty"`
	Secured   bool    `json:"secured"`
	Mine      bool    `json:"mine,omitempty"` // the access point this PC is connected to
}

// parseIEs reads the channel width from an access point's beacon: HT Operation
// (40 MHz) and VHT Operation (80/160 MHz). Unknown means 20 MHz.
func parseIEs(ies []byte, primary int) (width, center int) {
	width, center = 20, primary
	for i := 0; i+2 <= len(ies); {
		id, l := ies[i], int(ies[i+1])
		if i+2+l > len(ies) {
			break
		}
		b := ies[i+2 : i+2+l]
		switch {
		case id == 61 && l >= 2: // HT Operation
			if b[1]&0x04 != 0 { // any channel width
				switch b[1] & 0x03 {
				case 1:
					width, center = 40, primary+2
				case 3:
					width, center = 40, primary-2
				}
			}
		case id == 192 && l >= 3 && b[0] == 1: // VHT Operation: 80, 160 or 80+80
			seg0, seg1 := int(b[1]), int(b[2])
			width, center = 80, seg0
			if seg1 != 0 && absI(seg1-seg0) == 8 {
				width, center = 160, seg1
			}
		}
		i += 2 + l
	}
	return
}

func absI(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// ScanWiFi asks the Wi-Fi adapter for a fresh scan of nearby networks; results
// are ready a few seconds later. Scanning can briefly add latency on some
// adapters, so it's only done when asked.
func ScanWiFi() error {
	if procWlanOpenHandle.Find() != nil || procWlanScan.Find() != nil {
		return errors.New("Wi-Fi API not available")
	}
	var ver uint32
	var h windows.Handle
	if r, _, _ := procWlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&ver)), uintptr(unsafe.Pointer(&h))); r != 0 {
		return syscall.Errno(r)
	}
	defer procWlanCloseHandle.Call(uintptr(h), 0)
	var list uintptr
	if r, _, _ := procWlanEnumInterfaces.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&list))); r != 0 || list == 0 {
		return errors.New("no Wi-Fi adapter")
	}
	defer procWlanFreeMemory.Call(list)
	n := *(*uint32)(unsafe.Pointer(list))
	ifs := unsafe.Slice((*wlanInterfaceInfo)(unsafe.Pointer(list+8)), n)
	var last error = errors.New("no Wi-Fi adapter")
	for i := range ifs {
		r, _, _ := procWlanScan.Call(uintptr(h), uintptr(unsafe.Pointer(&ifs[i].Guid)), 0, 0, 0)
		if r == 0 {
			last = nil
		} else if r == uintptr(windows.ERROR_ACCESS_DENIED) {
			last = ErrLocationBlocked
		} else {
			last = syscall.Errno(r)
		}
	}
	return last
}

func macString(b [6]byte) string {
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5])
}

func phyName(t uint32) string {
	switch t {
	case 4:
		return "802.11a"
	case 5:
		return "802.11b"
	case 6:
		return "802.11g"
	case 7:
		return "802.11n (Wi-Fi 4)"
	case 8:
		return "802.11ac (Wi-Fi 5)"
	case 9:
		return "802.11ad"
	case 10:
		return "802.11ax (Wi-Fi 6/6E)"
	case 11:
		return "802.11be (Wi-Fi 7)"
	}
	return ""
}

func authName(a uint32) string {
	switch a {
	case 1:
		return "Open"
	case 2:
		return "Shared key (WEP)"
	case 3, 4:
		return "WPA"
	case 6, 7:
		return "WPA2"
	case 8:
		return "WPA3 (Enterprise)"
	case 9:
		return "WPA3 (Personal)"
	case 10:
		return "OWE"
	case 11:
		return "WPA3 (Enterprise)"
	}
	return ""
}

// FreqToChannel converts a centre frequency in kHz to a channel number and band.
func FreqToChannel(khz uint32) (int, float64) {
	mhz := int(khz / 1000)
	switch {
	case mhz == 2484:
		return 14, 2.4
	case mhz >= 2412 && mhz <= 2472:
		return (mhz - 2407) / 5, 2.4
	case mhz >= 5160 && mhz <= 5885:
		return (mhz - 5000) / 5, 5
	case mhz >= 5955 && mhz <= 7115:
		return (mhz - 5950) / 5, 6
	}
	return 0, 0
}

// ReadWiFi returns details of the connected Wi-Fi network. When withNeighbours is
// true it also lists nearby access points (uses the last scan; no new scan).
func ReadWiFi(withNeighbours bool) WiFiInfo {
	var info WiFiInfo
	if procWlanOpenHandle.Find() != nil {
		return info
	}
	var ver uint32
	var h windows.Handle
	if r, _, _ := procWlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&ver)), uintptr(unsafe.Pointer(&h))); r != 0 {
		return info
	}
	defer procWlanCloseHandle.Call(uintptr(h), 0)
	var list uintptr
	if r, _, _ := procWlanEnumInterfaces.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&list))); r != 0 || list == 0 {
		return info
	}
	defer procWlanFreeMemory.Call(list)
	n := *(*uint32)(unsafe.Pointer(list))
	if n == 0 {
		return info
	}
	info.Present = true
	ifs := unsafe.Slice((*wlanInterfaceInfo)(unsafe.Pointer(list+8)), n)
	var pick *wlanInterfaceInfo
	for i := range ifs {
		if ifs[i].State == wlanStateConnected {
			pick = &ifs[i]
			break
		}
	}
	if pick == nil {
		// not connected (on Ethernet, say): nearby networks can still be listed
		info.Interface = windows.UTF16ToString(ifs[0].Description[:])
		if withNeighbours {
			info.Neighbours, info.LocationBlocked = bssList(h, &ifs[0].Guid, "")
		}
		return info
	}
	info.Interface = windows.UTF16ToString(pick.Description[:])
	var size uint32
	var data uintptr
	r, _, _ := procWlanQueryInterface.Call(uintptr(h), uintptr(unsafe.Pointer(&pick.Guid)), wlanOpCurrentConnection, 0,
		uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&data)), 0)
	if r == uintptr(windows.ERROR_ACCESS_DENIED) {
		info.Connected = true
		info.LocationBlocked = true
		return info
	}
	if r != 0 || data == 0 {
		return info
	}
	ca := (*wlanConnectionAttributes)(unsafe.Pointer(data))
	info.Connected = ca.State == wlanStateConnected
	l := ca.Assoc.SSID.Len
	if l > 32 {
		l = 32
	}
	info.SSID = string(ca.Assoc.SSID.SSID[:l])
	info.BSSID = macString(ca.Assoc.Bssid)
	info.Profile = windows.UTF16ToString(ca.ProfileName[:])
	info.SignalPct = int(ca.Assoc.SignalQuality)
	info.PHY = phyName(ca.Assoc.PhyType)
	info.RxMbps = float64(ca.Assoc.RxRate) / 1000
	info.TxMbps = float64(ca.Assoc.TxRate) / 1000
	info.Security = authName(ca.Security.AuthAlgorithm)
	procWlanFreeMemory.Call(data)

	data = 0
	if r, _, _ := procWlanQueryInterface.Call(uintptr(h), uintptr(unsafe.Pointer(&pick.Guid)), wlanOpRSSI, 0,
		uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&data)), 0); r == 0 && data != 0 {
		info.RSSI = int(*(*int32)(unsafe.Pointer(data)))
		procWlanFreeMemory.Call(data)
	}
	data = 0
	if r, _, _ := procWlanQueryInterface.Call(uintptr(h), uintptr(unsafe.Pointer(&pick.Guid)), wlanOpChannelNumber, 0,
		uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&data)), 0); r == 0 && data != 0 {
		info.Channel = int(*(*uint32)(unsafe.Pointer(data)))
		procWlanFreeMemory.Call(data)
	}

	// BSS list: our own AP's band and width, and neighbours for channel crowding
	aps, _ := bssList(h, &pick.Guid, info.BSSID)
	for _, ap := range aps {
		if ap.Mine {
			info.BandGHz, info.WidthMHz, info.Center = ap.BandGHz, ap.WidthMHz, ap.Center
			if info.Channel == 0 {
				info.Channel = ap.Channel
			}
			if info.RSSI == 0 {
				info.RSSI = ap.RSSI
			}
		}
	}
	if withNeighbours {
		info.Neighbours = aps
	}
	if info.BandGHz == 0 && info.Channel > 0 {
		if info.Channel <= 14 {
			info.BandGHz = 2.4
		} else {
			info.BandGHz = 5
		}
	}
	return info
}

// bssList reads the access points from the adapter's last scan. mine is the
// BSSID this PC is connected to ("" if none).
func bssList(h windows.Handle, guid *windows.GUID, mine string) (aps []WiFiAP, blocked bool) {
	var bss uintptr
	r, _, _ := procWlanGetNetworkBssLst.Call(uintptr(h), uintptr(unsafe.Pointer(guid)), 0, 0, 0, 0, uintptr(unsafe.Pointer(&bss)))
	if r == uintptr(windows.ERROR_ACCESS_DENIED) {
		return nil, true
	}
	if r != 0 || bss == 0 {
		return nil, false
	}
	defer procWlanFreeMemory.Call(bss)
	total := *(*uint32)(unsafe.Pointer(bss))
	cnt := *(*uint32)(unsafe.Pointer(bss + 4))
	entries := unsafe.Slice((*wlanBssEntry)(unsafe.Pointer(bss+8)), cnt)
	for k := range entries {
		e := &entries[k]
		ch, band := FreqToChannel(e.ChCenterFreqKHz)
		mac := macString(e.Bssid)
		width, center := 20, ch
		entryOff := uintptr(8) + uintptr(k)*unsafe.Sizeof(*e)
		if e.IeSize > 0 && e.IeSize < 4096 && entryOff+uintptr(e.IeOffset)+uintptr(e.IeSize) <= uintptr(total) {
			ies := unsafe.Slice((*byte)(unsafe.Pointer(bss+entryOff+uintptr(e.IeOffset))), e.IeSize)
			width, center = parseIEs(ies, ch)
		}
		if band == 2.4 && width > 40 {
			width, center = 20, ch
		}
		sl := e.SSID.Len
		if sl > 32 {
			sl = 32
		}
		aps = append(aps, WiFiAP{SSID: string(e.SSID.SSID[:sl]), BSSID: mac, RSSI: int(e.Rssi), SignalPct: int(e.LinkQuality),
			Channel: ch, BandGHz: band, WidthMHz: width, Center: center, PHY: phyName(e.PhyType), Secured: e.Capability&0x10 != 0, Mine: mine != "" && mac == mine})
	}
	return aps, false
}

// LocationConsent reports the Windows location privacy settings relevant to Wi-Fi:
// the global switch and the "Let desktop apps access your location" switch.
type LocationConsent struct {
	Global      string `json:"global"`      // Allow | Deny | ""
	DesktopApps string `json:"desktopApps"` // Allow | Deny | ""
}

func ReadLocationConsent() LocationConsent {
	var c LocationConsent
	read := func(root registry.Key, path string) string {
		k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
		if err != nil {
			return ""
		}
		defer k.Close()
		v, _, _ := k.GetStringValue("Value")
		return v
	}
	base := `Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location`
	c.Global = read(registry.CURRENT_USER, base)
	if g := read(registry.LOCAL_MACHINE, base); strings.EqualFold(g, "Deny") {
		c.Global = "Deny"
	}
	c.DesktopApps = read(registry.CURRENT_USER, base+`\NonPackaged`)
	return c
}

var _ = syscall.Errno(0)

// ParseIEsForTest exposes parseIEs to tests in other packages.
func ParseIEsForTest(ies []byte, primary int) (int, int) { return parseIEs(ies, primary) }
