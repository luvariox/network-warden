package etw

import (
	"bytes"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	keywordProcess    = 0x10 // WINEVENT_KEYWORD_PROCESS
	eventProcessStart = 1
)

// OnProcessStart, when set, is told the program of every process that starts
// while a session runs (from many threads).
var OnProcessStart atomic.Pointer[func(pid uint32, path string)]

func onProcessEvent(rec *eventRecord) {
	fn := OnProcessStart.Load()
	if fn == nil || rec.ID != eventProcessStart || rec.UserData == 0 {
		return
	}
	data := unsafe.Slice((*byte)(unsafe.Pointer(rec.UserData)), rec.UserDataLength)
	pid, path, ok := parseProcessStart(data, rec.Version)
	if ok {
		(*fn)(pid, path)
	}
}

// deviceUTF16 is `\Device\` in UTF-16LE.
var deviceUTF16 = func() []byte {
	var b []byte
	for _, c := range `\Device\` {
		b = append(b, byte(c), 0)
	}
	return b
}()

// parseProcessStart reads ProcessID (always the first field) and ImageName
// from a ProcessStart event. The fields in between differ between Windows
// versions (sequence numbers, a variable-length SID…), so the image name is
// found by its \Device\ prefix instead of a fixed position.
func parseProcessStart(b []byte, version uint8) (uint32, string, bool) {
	if len(b) < 8 {
		return 0, "", false
	}
	for i := 4; i+len(deviceUTF16) <= len(b); i++ {
		if bytes.Equal(b[i:i+len(deviceUTF16)], deviceUTF16) {
			if nt := utf16z(b[i:], 1024); nt != "" {
				return le32(b), dosPath(nt), true
			}
		}
	}
	return 0, "", false
}

var drives struct {
	sync.Mutex
	m map[string]string // \Device\HarddiskVolume3 -> C:
}

// dosPath turns \Device\HarddiskVolume3\Windows\x.exe into C:\Windows\x.exe.
func dosPath(nt string) string {
	if !strings.HasPrefix(nt, `\Device\`) {
		return nt
	}
	drives.Lock()
	defer drives.Unlock()
	for try := 0; try < 2; try++ {
		if drives.m == nil || try == 1 {
			drives.m = map[string]string{}
			buf := make([]uint16, 512)
			for c := 'A'; c <= 'Z'; c++ {
				d := string(c) + ":"
				p, _ := windows.UTF16PtrFromString(d)
				if n, err := windows.QueryDosDevice(p, &buf[0], uint32(len(buf))); err == nil && n > 0 {
					drives.m[strings.ToLower(windows.UTF16ToString(buf))] = d
				}
			}
		}
		for dev, d := range drives.m {
			if strings.HasPrefix(strings.ToLower(nt), dev+`\`) {
				return d + nt[len(dev):]
			}
		}
	}
	return nt
}
