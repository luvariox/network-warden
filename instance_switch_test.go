package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSwitchQuestion(t *testing.T) {
	self := `C:\Users\x\Downloads\NetworkWarden (1).exe`
	old := appVersion
	defer func() { appVersion = old }()
	appVersion = "2.0.0-beta.4"
	for _, c := range []struct {
		exe, ver string
		ask      bool
	}{
		{`C:\Users\x\Downloads\NetworkWarden.exe`, "2.0.0-beta.1", true},  // older version: offer to switch
		{self, "2.0.0-beta.1", true},                                      // same file but older (updated in place): switch
		{`C:\Users\x\Downloads\NetworkWarden.exe`, "2.0.0-beta.4", false}, // same version: just open its dashboard
		{`C:\Users\x\Downloads\NetworkWarden.exe`, "2.0.0-beta.5", false}, // newer one running: never downgrade
		{`C:\Users\x\Downloads\NetworkWarden.exe`, "", true},              // unknown version (password), other file: ask
		{self, "", false}, // unknown version, same file: second start
	} {
		q := switchQuestion(&runningCopy{exe: c.exe, version: c.ver}, self)
		if (q != "") != c.ask {
			t.Errorf("%s %q: asked=%v", c.exe, c.ver, q != "")
		}
		if q != "" && c.ver != "" && !strings.Contains(q, c.ver) {
			t.Errorf("question doesn't name the running version: %s", q)
		}
	}
}

func TestBaseDirFor(t *testing.T) {
	d := t.TempDir()
	exe := filepath.Join(d, "NetworkWarden.exe")
	if got := baseDirFor(exe); got != filepath.Join(os.Getenv("LOCALAPPDATA"), "NetworkWarden") {
		t.Fatal(got)
	}
	os.WriteFile(filepath.Join(d, "portable.txt"), nil, 0o644)
	if got := baseDirFor(exe); got != d {
		t.Fatal(got)
	}
}

// An "update available" note saved by an older version must not be offered
// once this version is the same or newer.
func TestStaleUpdateBanner(t *testing.T) {
	e := newTestEngine(t)
	old := appVersion
	defer func() { appVersion = old }()
	appVersion = "2.0.0-beta.3"
	e.store.SetMeta("update", `{"checked":1,"latest":"2.0.0-beta.2","available":true,"url":"https://github.com/x"}`)
	if v := e.State(false); v.Update != nil {
		t.Fatal("offered an older version:", string(v.Update))
	}
	e.store.SetMeta("update", `{"checked":1,"latest":"2.0.0-beta.4","available":true,"url":"https://github.com/x"}`)
	if v := e.State(false); v.Update == nil {
		t.Fatal("newer version not offered")
	}
}
