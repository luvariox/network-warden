package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/luvariox/network-warden/internal/tray"
	"github.com/luvariox/network-warden/internal/win"
)

// When a copy for the same data folder is already running, a second start
// normally just opens its dashboard. If the running copy is an older version
// (someone downloaded the new exe by hand), this asks whether to switch: the
// old copy is closed the same careful way as when Windows shuts down (nothing
// measured is lost), and this one starts in its place.

type runningCopy struct {
	pid     uint32
	hwnd    uintptr
	exe     string
	version string // "" if its dashboard didn't say (e.g. it has a password)
}

var (
	user32                  = windows.NewLazySystemDLL("user32.dll")
	pEnumWindows            = user32.NewProc("EnumWindows")
	pGetClassNameW          = user32.NewProc("GetClassNameW")
	pGetWindowThreadPID     = user32.NewProc("GetWindowThreadProcessId")
	pSendMessageTimeout     = user32.NewProc("SendMessageTimeoutW")
	pMessageBoxW            = user32.NewProc("MessageBoxW")
	pRegisterWindowMessageW = user32.NewProc("RegisterWindowMessageW")
)

const trayClass = "NetworkWardenTrayWnd"

// trayWindows lists the tray windows of other running Network Warden copies.
func trayWindows() map[uint32]uintptr {
	found := map[uint32]uintptr{}
	self := uint32(os.Getpid())
	cb := syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
		buf := make([]uint16, 64)
		n, _, _ := pGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n > 0 && windows.UTF16ToString(buf[:n]) == trayClass {
			var pid uint32
			pGetWindowThreadPID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
			if pid != 0 && pid != self {
				found[pid] = hwnd
			}
		}
		return 1
	})
	pEnumWindows.Call(cb, 0)
	return found
}

func processExe(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// baseDirFor works out which data folder a copy at exe uses (as baseDir does).
func baseDirFor(exe string) string {
	d := filepath.Dir(exe)
	for _, marker := range []string{"networkwarden.json", "portable.txt"} {
		if _, err := os.Stat(filepath.Join(d, marker)); err == nil {
			return d
		}
	}
	return filepath.Join(os.Getenv("LOCALAPPDATA"), "NetworkWarden")
}

// findRunningCopy finds the copy that uses the same data folder as this one.
func findRunningCopy(base string, port int) *runningCopy {
	for pid, hwnd := range trayWindows() {
		exe := processExe(pid)
		if exe == "" || !strings.EqualFold(filepath.Clean(baseDirFor(exe)), filepath.Clean(base)) {
			continue
		}
		return &runningCopy{pid: pid, hwnd: hwnd, exe: exe, version: dashboardVersion(port)}
	}
	return nil
}

func dashboardVersion(port int) string {
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/api/about", port))
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var a struct {
		Version string `json:"version"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 || json.Unmarshal(b, &a) != nil {
		return ""
	}
	return a.Version
}

// switchQuestion returns the question to ask, or "" when this start should just
// open the running copy's dashboard (same or newer version, same exe).
func switchQuestion(rc *runningCopy, self string) string {
	sameExe := strings.EqualFold(filepath.Clean(rc.exe), filepath.Clean(self))
	switch {
	case rc.version != "" && NewerVersion(appVersion, rc.version):
		return fmt.Sprintf("Network Warden %s is already running. This is version %s.\n\nSwitch to %s now? The running copy is closed safely first, and your settings and history are kept.", rc.version, appVersion, appVersion)
	case rc.version == "" && !sameExe:
		return fmt.Sprintf("Another copy of Network Warden is already running:\n%s\n\nClose it and use this copy (version %s) instead? Your settings and history are kept.", rc.exe, appVersion)
	}
	return ""
}

func askYesNo(title, text string) bool {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(text)
	r, _, _ := pMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x04|0x20|0x10000) // yes/no, question, foreground
	return r == 6                                                                                              // IDYES
}

// closeCopy asks the running copy to save and close (its "Windows is shutting
// down" path), then ends it. Returns once the process is gone.
func closeCopy(rc *runningCopy) error {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, rc.pid)
	if err != nil {
		return fmt.Errorf("couldn't reach the running copy: %w", err)
	}
	defer windows.CloseHandle(h)
	var res uintptr
	// copies from beta 4 on understand the switch message; older ones get
	// WM_ENDSESSION ("Windows is ending"), which saves and closes the same way
	sm, _ := windows.UTF16PtrFromString(tray.SwitchMessage)
	msg, _, _ := pRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(sm)))
	if ok, _, _ := pSendMessageTimeout.Call(rc.hwnd, msg, 0, 0, 0x0002 /*SMTO_ABORTIFHUNG*/, 30000, uintptr(unsafe.Pointer(&res))); ok == 0 || res != 1 {
		pSendMessageTimeout.Call(rc.hwnd, 0x0016, 1, 0, 0x0002, 30000, uintptr(unsafe.Pointer(&res)))
	}
	if ev, _ := windows.WaitForSingleObject(h, 2000); ev == windows.WAIT_OBJECT_0 {
		return nil
	}
	windows.TerminateProcess(h, 0)
	if ev, _ := windows.WaitForSingleObject(h, 10000); ev != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("the running copy didn't close")
	}
	return nil
}

// takeOver is called when another copy holds the single-instance lock. It
// returns true if that copy was closed and this one should start.
func takeOver(base string, port int, dataDir string) bool {
	rc := findRunningCopy(base, port)
	if rc == nil {
		return false
	}
	self, _ := os.Executable()
	q := switchQuestion(rc, self)
	if q == "" || !askYesNo("Network Warden", q) {
		return false
	}
	if err := closeCopy(rc); err != nil {
		win.MessageBox("Network Warden", fmt.Sprintf("Network Warden couldn't switch: %v.\n\nQuit the running copy from its tray icon, then start this one again.", err))
		return false
	}
	// the lock is released when the old process ends
	for i := 0; i < 50; i++ {
		if singleInstance(dataDir, base == filepath.Join(os.Getenv("LOCALAPPDATA"), "NetworkWarden")) {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}
