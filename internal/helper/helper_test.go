package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidProgram(t *testing.T) {
	exe, _ := os.Executable() // the test binary is a real .exe
	if p, err := validProgram(exe); err != nil || p != filepath.Clean(exe) {
		t.Fatalf("valid exe rejected: %v", err)
	}
	if p, err := validProgram("System"); err != nil || p != "System" {
		t.Fatal("System must be accepted")
	}
	bad := []string{`\\attacker\share\x.exe`, `\\?\C:\Windows\notepad.exe`, `\\.\C:\Windows\notepad.exe`, `//attacker/share/x.exe`,
		`C:Windows\notepad.exe`, `C:\Windows\notepad.exe:evil.exe`, "C:\\Windows\\notepad.exe\x00.txt", `C:\Windows\..\..\x.exe`,
		"notepad.exe", `C:\Windows\*.exe`, `C:\nope\missing.exe`, `C:\Windows\win.ini`, `C:\Windows`, "C:\\a\"b.exe", "C:\\x.exe\r\nNew-NetFirewallRule"}
	for _, b := range bad {
		if _, err := validProgram(b); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
}

func TestRuleNames(t *testing.T) {
	n := ruleName("block", `C:\Apps\Game.exe`, 60)
	if !strings.HasPrefix(n, RulePrefix+"block Game.exe until ") {
		t.Fatal(n)
	}
	if strings.Contains(ruleName("allow", `C:\a\b.exe`, 0), "until") {
		t.Fatal("permanent rule must not expire")
	}
}

func TestPolicyValidation(t *testing.T) {
	if setOutbound("Public; Remove-Item", "Block") == nil || setOutbound("Public", "Block; x") == nil {
		t.Fatal("injection not rejected")
	}
	if !sidPattern.MatchString("S-1-5-21-1004336348-1177238915-682003330-1001") || sidPattern.MatchString("S-1-1-0") || sidPattern.MatchString("S-1-5-21-1-2-3-4)(A;;GA;;;WD") {
		t.Fatal("SID validation")
	}
}

func TestHandleRejectsUnknownAndForeignRules(t *testing.T) {
	s := &server{}
	if r := s.handle(Request{Cmd: "format-c"}); r.OK {
		t.Fatal("unknown command accepted")
	}
	if r := s.handle(Request{Cmd: "remove-rule", Rule: "Core Networking - DNS (UDP-Out)"}); r.OK {
		t.Fatal("may only remove its own rules")
	}
	if r := s.handle(Request{Cmd: "close-tcp", LocalIP: "x", RemoteIP: "1.1.1.1", LocalPort: 1, RemotePort: 1}); r.OK {
		t.Fatal("invalid connection accepted")
	}
	if r := s.handle(Request{Cmd: "block-app", Path: `C:\Windows\System32\cmd.exe`, Minutes: -5}); r.OK {
		t.Fatal("negative duration accepted")
	}
	if r := s.handle(Request{Cmd: "version"}); !r.OK || r.Version != Version {
		t.Fatal("version")
	}
}

func TestPathsAreNotFromEnvironment(t *testing.T) {
	t.Setenv("ProgramFiles", `C:\Users\Public\evil`)
	t.Setenv("ProgramData", `C:\Users\Public\evil`)
	t.Setenv("SystemRoot", `C:\Users\Public\evil`)
	for _, p := range []string{InstallDir(), DataDir(), systemRoot()} {
		if strings.Contains(p, "evil") {
			t.Fatalf("path taken from the environment: %s", p)
		}
	}
	if !strings.HasPrefix(DataDir(), InstallDir()) {
		t.Fatal("helper data must live inside the admin-only install folder")
	}
}
