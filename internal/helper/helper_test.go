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

func TestAddRulesScriptHandlesEachItem(t *testing.T) {
	// run the real script with the firewall cmdlet swapped for a harmless echo
	script := strings.Replace(addRulesScript, "New-NetFirewallRule", "& { param($DisplayName,$Group,$Direction,$Action,$Program,$Profile,$Description) \"$DisplayName|$Program|$Action|$Group\" }", 1)
	script = strings.Replace(script, "| Out-Null", "", 1)
	script = strings.NewReplacer("-DisplayName ", "", "-Group ", "", "-Direction ", "", "-Action ", "", "-Program ", "", "-Profile ", "", "-Description ", "").Replace(script)
	list := `[{"N":"Network Warden: allow a.exe (strict)","P":"C:\\A\\a.exe"},{"N":"Network Warden: allow b'; Remove-Item x #.exe","P":"C:\\B\\b.exe"}]`
	out, err := ps(script, map[string]string{"LIST": list, "GROUP": RuleGroup, "ACTION": "Allow"})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
	if len(lines) != 2 || lines[0] != `Network Warden: allow a.exe (strict)|C:\A\a.exe|Allow|Network Warden` ||
		lines[1] != `Network Warden: allow b'; Remove-Item x #.exe|C:\B\b.exe|Allow|Network Warden` {
		t.Fatalf("%q", lines)
	}
}

// stubs that stand in for the firewall cmdlets (PowerShell functions win over cmdlets)
const fakeFirewall = `function Get-NetFirewallRule { param($Group, $ErrorAction) if ($env:NW_FAKE -eq '') { throw 'No MSFT_NetFirewallRule objects found' }; $env:NW_FAKE -split ',' | ForEach-Object { [pscustomobject]@{ DisplayName = $_ } } }; ` +
	`function Remove-NetFirewallRule { process { 'removed ' + $_.DisplayName } }; `

func TestRemoveRulesScript(t *testing.T) {
	run := func(existing, list, all string) string {
		out, err := ps(fakeFirewall+removeRulesScript, map[string]string{"FAKE": existing, "LIST": list, "GROUP": RuleGroup, "ALL": all})
		if err != nil {
			t.Fatalf("existing=%q list=%s: %v", existing, list, err)
		}
		return strings.ReplaceAll(out, "\r", "")
	}
	if got := run("a,b,c", `["a","c"]`, "0"); got != "removed a\nremoved c" {
		t.Fatalf("%q", got)
	}
	if got := run("a", `["gone"]`, "0"); got != "" { // already removed: not an error
		t.Fatalf("%q", got)
	}
	if got := run("", `["a"]`, "0"); got != "" { // empty group (Windows throws): not an error
		t.Fatalf("%q", got)
	}
	if got := run("x,y", `[]`, "1"); got != "removed x\nremoved y" {
		t.Fatalf("%q", got)
	}
	if got := run("a", `["a"]`, "0"); got != "removed a" { // single-item list
		t.Fatalf("%q", got)
	}
}

func TestStrictRuleNamesUniquePerPath(t *testing.T) {
	a, b := pathTag(`C:\Program Files\A\claude.exe`), pathTag(`C:\Users\x\B\claude.exe`)
	if a == b || pathTag(`C:\A\x.exe`) != pathTag(`c:\a\X.EXE`) {
		t.Fatal(a, b)
	}
}
