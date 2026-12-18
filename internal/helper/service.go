package helper

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/luvariox/network-warden/internal/dnsfilter"
	"github.com/luvariox/network-warden/internal/win"
)

// state is persisted so temporary blocks expire and strict mode can always be undone.
type state struct {
	Rules      []Rule            `json:"rules"`
	Strict     bool              `json:"strict"`
	PrevPolicy map[string]string `json:"prevPolicy,omitempty"` // profile -> DefaultOutboundAction before strict mode
	RevertAt   int64             `json:"revertAt,omitempty"`   // strict mode applied, waiting for "confirm"
	DNS        dnsState          `json:"dns"`                  // DNS blocking
}

type server struct {
	mu    sync.Mutex
	st    state
	timer *time.Timer
}

func statePath() string { return filepath.Join(DataDir(), "state.json") }

func (s *server) load() {
	b, err := os.ReadFile(statePath())
	if err == nil {
		json.Unmarshal(b, &s.st)
	}
}

func (s *server) save() {
	b, _ := json.MarshalIndent(s.st, "", "  ")
	tmp := statePath() + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, statePath())
	}
}

// ---------- PowerShell (values only ever passed through environment variables) ----------

func ps(script string, env map[string]string) (string, error) {
	cmd := exec.Command(filepath.Join(systemRoot(), `System32\WindowsPowerShell\v1.0\powershell.exe`),
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "$ErrorActionPreference='Stop'; "+script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, "NW_"+k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return "", fmt.Errorf("%v: %s", err, msg)
	}
	return strings.TrimSpace(string(out)), nil
}

// addRules creates many rules with one PowerShell start (each start takes about a
// second, so one per rule would be far too slow for strict mode).
func addRules(names, programs []string, action string) error {
	type item struct{ N, P string }
	items := make([]item, len(names))
	for i := range names {
		items[i] = item{names[i], programs[i]}
	}
	list, _ := json.Marshal(items)
	_, err := ps(addRulesScript, map[string]string{"LIST": string(list), "GROUP": RuleGroup, "ACTION": action})
	return err
}

// The parentheses matter: Windows PowerShell 5.1 passes a parsed JSON array down
// the pipeline as one object unless it is enumerated first.
const addRulesScript = `($env:NW_LIST | ConvertFrom-Json) | ForEach-Object { New-NetFirewallRule -DisplayName $_.N -Group $env:NW_GROUP -Direction Outbound -Action $env:NW_ACTION -Program $_.P -Profile Any -Description 'Created by Network Warden' | Out-Null }`

func addRule(name, action, program string) error {
	_, err := ps(`New-NetFirewallRule -DisplayName $env:NW_NAME -Group $env:NW_GROUP -Direction Outbound -Action $env:NW_ACTION -Program $env:NW_PATH -Profile Any -Description 'Created by Network Warden' | Out-Null`,
		map[string]string{"NAME": name, "GROUP": RuleGroup, "ACTION": action, "PATH": program})
	return err
}

// removeRulesScript deletes our rules whose names are in NW_LIST (or all of
// them when NW_ALL=1). Rules that are already gone are not an error: Windows
// reports an empty group as a failure, which is caught here.
const removeRulesScript = `$names = ($env:NW_LIST | ConvertFrom-Json); ` +
	`try { $rules = @(Get-NetFirewallRule -Group $env:NW_GROUP -ErrorAction Stop) } catch { $rules = @() }; ` +
	`$rules | Where-Object { $env:NW_ALL -eq '1' -or $names -contains $_.DisplayName } | Remove-NetFirewallRule`

func removeRules(names []string) error {
	if len(names) == 0 {
		return nil
	}
	list, _ := json.Marshal(names)
	_, err := ps(removeRulesScript, map[string]string{"LIST": string(list), "GROUP": RuleGroup, "ALL": "0"})
	return err
}

func removeRule(name string) error { return removeRules([]string{name}) }

func removeAllRules() error {
	_, err := ps(removeRulesScript, map[string]string{"LIST": "[]", "GROUP": RuleGroup, "ALL": "1"})
	return err
}

func outboundPolicy() (map[string]string, error) {
	out, err := ps(`Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.DefaultOutboundAction)" }`, nil)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			m[k] = v
		}
	}
	if len(m) == 0 {
		return nil, errors.New("couldn't read the firewall profiles")
	}
	return m, nil
}

var profileName = regexp.MustCompile(`^(Domain|Private|Public)$`)
var policyValue = regexp.MustCompile(`^(Allow|Block|NotConfigured)$`)

func setOutbound(profile, value string) error {
	if !profileName.MatchString(profile) || !policyValue.MatchString(value) {
		return fmt.Errorf("invalid profile/policy %q=%q", profile, value)
	}
	_, err := ps(`Set-NetFirewallProfile -Name $env:NW_PROFILE -DefaultOutboundAction $env:NW_VALUE`, map[string]string{"PROFILE": profile, "VALUE": value})
	return err
}

// ---------- validation ----------

// localPath matches a drive-letter path such as C:\Apps\x.exe. Network paths
// (\\server\share) and device paths (\\?\, \\.\) are refused: the helper runs as
// SYSTEM, and touching a network path would make the PC sign in to that server.
var localPath = regexp.MustCompile(`^[A-Za-z]:\\[^\\]`)

func validProgram(p string) (string, error) {
	if p == "System" {
		return p, nil
	}
	if !localPath.MatchString(p) || strings.ContainsAny(p, "*?\"<>|\r\n\x00") || strings.Contains(p[2:], ":") {
		return "", errors.New("program must be a full path on this PC")
	}
	p = filepath.Clean(p)
	if !strings.EqualFold(filepath.Ext(p), ".exe") {
		return "", errors.New("only .exe programs can be blocked or allowed")
	}
	if !localPath.MatchString(p) { // still local after cleaning
		return "", errors.New("program must be a full path on this PC")
	}
	if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
		return "", errors.New("program not found: " + p)
	}
	return p, nil
}

// pathTag tells apart programs with the same file name (e.g. two claude.exe).
func pathTag(p string) string {
	h := fnv.New32a()
	h.Write([]byte(strings.ToLower(p)))
	return fmt.Sprintf("#%06x", h.Sum32()&0xffffff)
}

func ruleName(action, program string, minutes int) string {
	n := RulePrefix + action + " " + filepath.Base(program)
	if minutes > 0 {
		n += " until " + time.Now().Add(time.Duration(minutes)*time.Minute).Format("Jan 2 15:04")
	}
	return n + " #" + fmt.Sprint(time.Now().UnixNano()%1e6)
}

// ---------- command handling ----------

func (s *server) handle(req Request) Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	resp := Response{OK: true, Version: Version}
	fail := func(err error) Response {
		log.Printf("  failed: %v", err)
		return Response{Error: err.Error(), Strict: s.st.Strict, PendingRevert: s.st.RevertAt}
	}
	switch req.Cmd {
	case "version":
	case "net-usage":
		u, n, err := netUsageDrain()
		if err != nil {
			return fail(err)
		}
		resp.Usage, resp.Events = u, n
	case "list":
		resp.Rules = s.st.Rules
	case "dns-status":
		resp.DNS = s.dnsStatus()
	case "dns-stats":
		resp.DNSStats = dnsDrain()
	case "dns-check":
		name := dnsfilter.Normalize(req.Name)
		if name == "" {
			return fail(errors.New("enter a website name like ads.example.com"))
		}
		resp.Blocked, resp.List = dnsb.rules.Load().Match(name)
	case "dns-config":
		if err := validDNSConfig(req.DNSConfig); err != nil {
			return fail(err)
		}
		log.Printf("dns-config: %d lists, %d allowed, %d blocked", len(req.DNSConfig.Lists), len(req.DNSConfig.Allow), len(req.DNSConfig.Block))
		s.st.DNS.Config = *req.DNSConfig
		s.save()
		removeOldLists(s.st.DNS.Config)
		buildRules(s.st.DNS.Config, nil)
		if s.st.DNS.Enabled { // lists are only downloaded while blocking is on
			go refreshLists(s.st.DNS.Config, false)
		}
		resp.DNS = s.dnsStatus()
	case "dns-update":
		if !s.st.DNS.Enabled {
			return fail(errors.New("turn DNS blocking on first"))
		}
		go refreshLists(s.st.DNS.Config, true)
		resp.DNS = s.dnsStatus()
	case "dns-on":
		dnsb.mu.Lock()
		dnsb.lastErr = ""
		dnsb.mu.Unlock()
		if err := s.dnsOn(); err != nil {
			return fail(err)
		}
		resp.DNS = s.dnsStatus()
	case "dns-off":
		if err := s.dnsOff(false); err != nil {
			return fail(fmt.Errorf("blocking is off, but a DNS setting couldn't be put back: %v", err))
		}
		dnsb.mu.Lock()
		dnsb.lastErr = ""
		dnsb.mu.Unlock()
		resp.DNS = s.dnsStatus()
	case "dns-pause":
		if req.PauseSec < 0 || req.PauseSec > 24*3600 {
			return fail(errors.New("invalid pause"))
		}
		until := int64(0)
		if req.PauseSec > 0 {
			until = time.Now().Add(time.Duration(req.PauseSec) * time.Second).UnixMilli()
		}
		log.Printf("dns-pause %ds", req.PauseSec)
		s.st.DNS.PausedUntil = until
		dnsb.paused.Store(until)
		s.save()
		flushDNSCache()
		resp.DNS = s.dnsStatus()
	case "close-tcp":
		if net.ParseIP(req.LocalIP) == nil || net.ParseIP(req.RemoteIP) == nil || req.LocalPort <= 0 || req.LocalPort > 65535 || req.RemotePort <= 0 || req.RemotePort > 65535 {
			return fail(errors.New("invalid connection"))
		}
		log.Printf("close-tcp %s:%d -> %s:%d", req.LocalIP, req.LocalPort, req.RemoteIP, req.RemotePort)
		if err := win.CloseTCP(req.LocalIP, req.LocalPort, req.RemoteIP, req.RemotePort); err != nil {
			return fail(err)
		}
	case "block-app", "allow-app":
		action := "Block"
		if req.Cmd == "allow-app" {
			action = "Allow"
		}
		p, err := validProgram(req.Path)
		if err != nil {
			return fail(err)
		}
		if req.Minutes < 0 || req.Minutes > 60*24*30 {
			return fail(errors.New("invalid duration"))
		}
		name := ruleName(strings.ToLower(action), p, req.Minutes)
		log.Printf("%s %s (%d min) as %q", req.Cmd, p, req.Minutes, name)
		if err := addRule(name, action, p); err != nil {
			return fail(err)
		}
		r := Rule{Name: name, Action: strings.ToLower(action), Path: p, Created: time.Now().UnixMilli()}
		if req.Minutes > 0 {
			r.Expires = time.Now().Add(time.Duration(req.Minutes) * time.Minute).UnixMilli()
		}
		s.st.Rules = append(s.st.Rules, r)
		s.save()
		resp.Rules = s.st.Rules
	case "remove-rule":
		idx := -1
		for i, r := range s.st.Rules {
			if r.Name == req.Rule {
				idx = i
			}
		}
		if idx < 0 || !strings.HasPrefix(req.Rule, RulePrefix) {
			return fail(errors.New("not a Network Warden rule"))
		}
		log.Printf("remove-rule %q", req.Rule)
		if err := removeRule(req.Rule); err != nil {
			return fail(err)
		}
		s.st.Rules = append(s.st.Rules[:idx], s.st.Rules[idx+1:]...)
		s.save()
		resp.Rules = s.st.Rules
	case "strict-on":
		if s.st.Strict {
			return fail(errors.New("strict mode is already on"))
		}
		if err := s.strictOn(req.Allow, req.RevertSec); err != nil {
			s.strictOff()
			return fail(err)
		}
	case "confirm":
		if s.st.RevertAt == 0 {
			return fail(errors.New("nothing to confirm"))
		}
		log.Printf("strict mode confirmed")
		if s.timer != nil {
			s.timer.Stop()
		}
		s.st.RevertAt = 0
		s.save()
	case "strict-off":
		log.Printf("strict-off")
		if err := s.strictOff(); err != nil {
			return fail(err)
		}
	case "restore":
		log.Printf("restore: removing all Network Warden rules and strict mode")
		if err := s.restoreAll(); err != nil {
			return fail(err)
		}
	default:
		return fail(errors.New("unknown command"))
	}
	resp.Strict, resp.PendingRevert = s.st.Strict, s.st.RevertAt
	return resp
}

// essentials stay allowed in strict mode so Windows keeps working.
func systemRoot() string {
	if d, err := windows.GetSystemWindowsDirectory(); err == nil && d != "" {
		return d
	}
	return `C:\Windows`
}

func essentials() []string {
	root := systemRoot()
	list := []string{"System", filepath.Join(root, `System32\svchost.exe`), filepath.Join(root, `System32\lsass.exe`),
		filepath.Join(root, `System32\services.exe`), filepath.Join(InstallDir(), "NetworkWarden.exe")}
	if exe, err := os.Executable(); err == nil {
		list = append(list, exe)
	}
	return list
}

func (s *server) strictOn(allow []string, revertSec int) error {
	if revertSec < 20 || revertSec > 600 {
		revertSec = 60
	}
	prev, err := outboundPolicy()
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	var progs []string
	for _, p := range append(essentials(), allow...) {
		vp, err := validProgram(p)
		if err != nil || seen[strings.ToLower(vp)] {
			continue
		}
		seen[strings.ToLower(vp)] = true
		progs = append(progs, vp)
	}
	log.Printf("strict-on: allowing %d programs, revert in %ds unless confirmed", len(progs), revertSec)
	s.st.PrevPolicy, s.st.Strict = prev, true
	s.st.RevertAt = time.Now().Add(time.Duration(revertSec) * time.Second).UnixMilli()
	s.save() // saved before any change, so a crash can always be undone
	var names []string
	for _, p := range progs {
		name := RulePrefix + "allow " + filepath.Base(p) + " (strict) " + pathTag(p)
		names = append(names, name)
		s.st.Rules = append(s.st.Rules, Rule{Name: name, Action: "allow", Path: p, Created: time.Now().UnixMilli(), Strict: true})
	}
	s.save() // recorded first, so strict-off removes them even if creation stops halfway
	if err := addRules(names, progs, "Allow"); err != nil {
		return err
	}
	for prof := range prev {
		if err := setOutbound(prof, "Block"); err != nil {
			return err
		}
	}
	s.armRevert()
	return nil
}

func (s *server) armRevert() {
	if s.st.RevertAt == 0 {
		return
	}
	d := time.Until(time.UnixMilli(s.st.RevertAt))
	if d < 0 {
		d = 0
	}
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(d, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.st.RevertAt != 0 {
			log.Printf("strict mode not confirmed in time: reverting")
			s.strictOff()
		}
	})
}

func (s *server) strictOff() error {
	var firstErr error
	for prof, v := range s.st.PrevPolicy {
		if v == "" {
			v = "NotConfigured"
		}
		if err := setOutbound(prof, v); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if len(s.st.PrevPolicy) == 0 && s.st.Strict {
		for _, prof := range []string{"Domain", "Private", "Public"} {
			setOutbound(prof, "NotConfigured")
		}
	}
	policyOK := firstErr == nil
	var strictNames []string
	for _, r := range s.st.Rules {
		if r.Strict {
			strictNames = append(strictNames, r.Name)
		}
	}
	if err := removeRules(strictNames); err != nil {
		log.Printf("  removing strict-mode rules: %v", err)
		if firstErr == nil {
			firstErr = err
		}
	} else {
		keep := s.st.Rules[:0]
		for _, r := range s.st.Rules {
			if !r.Strict {
				keep = append(keep, r)
			}
		}
		s.st.Rules = keep
	}
	// strict mode is off once the normal firewall policy is back; leftover
	// rules stay listed and are removed by "Remove all my rules"
	if policyOK {
		s.st.Strict, s.st.PrevPolicy = false, nil
	}
	s.st.RevertAt = 0
	if s.timer != nil {
		s.timer.Stop()
	}
	s.save()
	return firstErr
}

func (s *server) restoreAll() error {
	err := s.strictOff()
	if e2 := removeAllRules(); e2 != nil && err == nil {
		err = e2
	}
	if err == nil {
		s.st.Rules = nil
		s.save()
	}
	return err
}

// expire removes temporary blocks whose time is up.
func (s *server) expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UnixMilli()
	keep := s.st.Rules[:0]
	changed := false
	for _, r := range s.st.Rules {
		if r.Expires > 0 && r.Expires <= now {
			log.Printf("expired: %q", r.Name)
			if removeRule(r.Name) == nil {
				changed = true
				continue
			}
		}
		keep = append(keep, r)
	}
	s.st.Rules = keep
	if changed {
		s.save()
	}
}

// ---------- pipe server & service ----------

func (s *server) serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(90 * time.Second))
			line, err := bufio.NewReader(io.LimitReader(c, 256<<10)).ReadBytes('\n')
			if err != nil {
				return
			}
			var req Request
			var resp Response
			if json.Unmarshal(line, &req) != nil {
				resp = Response{Error: "bad request"}
			} else {
				if req.Cmd != "version" && req.Cmd != "list" && req.Cmd != "net-usage" && !strings.HasPrefix(req.Cmd, "dns-") {
					log.Printf("request: %s", req.Cmd)
				}
				resp = s.handle(req)
			}
			json.NewEncoder(c).Encode(resp)
		}(c)
	}
}

type service struct{ sid string }

func (h *service) Execute(args []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	s := &server{}
	s.load()
	// a strict-mode change that was never confirmed (e.g. the PC restarted) is undone
	if s.st.RevertAt != 0 {
		log.Printf("unconfirmed strict mode found at start: reverting")
		s.mu.Lock()
		s.strictOff()
		s.mu.Unlock()
	}
	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;" + h.sid + ")"
	l, err := winio.ListenPipe(PipeName, &winio.PipeConfig{SecurityDescriptor: sddl, MessageMode: false})
	if err != nil {
		log.Printf("pipe: %v", err)
		return true, 1
	}
	go s.serve(l)
	go func() {
		s.mu.Lock()
		s.dnsStart()
		s.mu.Unlock()
	}()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	log.Printf("helper running (allowed user %s)", h.sid)
	for {
		select {
		case <-tick.C:
			s.expire()
			go s.dnsTick()
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				l.Close()
				stopNetUsage()
				s.mu.Lock()
				s.dnsOff(true) // Windows' own DNS settings come back while the helper isn't running
				s.mu.Unlock()
				log.Printf("helper stopping")
				return false, 0
			}
		}
	}
}

var logFile *os.File

func openLog() {
	if _, err := os.Stat(InstallDir()); err != nil {
		return // not installed yet: nothing is created before the folder is secured
	}
	os.MkdirAll(DataDir(), 0o755)
	f, err := os.OpenFile(filepath.Join(DataDir(), "helper.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err == nil {
		if st, _ := f.Stat(); st != nil && st.Size() > 2<<20 {
			f.Truncate(0)
		}
		log.SetOutput(f)
		logFile = f
	}
}

// closeLog releases helper.log so uninstall can delete it.
func closeLog() {
	log.SetOutput(io.Discard)
	if logFile != nil {
		logFile.Close()
		logFile = nil
	}
}

// protectDir lets only SYSTEM and Administrators change a folder (users may read).
func protectDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

var sidPattern = regexp.MustCompile(`^S-1-5-21(-\d+){4}$`)

// Main runs the helper modes: install, uninstall (elevated) and service (by the SCM).
func Main(mode, sid string) int {
	openLog()
	switch mode {
	case "service":
		if !sidPattern.MatchString(sid) {
			log.Printf("refusing to start: invalid user SID %q", sid)
			return 2
		}
		if err := svc.Run(ServiceName, &service{sid: sid}); err != nil {
			log.Printf("service: %v", err)
			return 1
		}
		return 0
	case "install":
		if err := install(sid); err != nil {
			log.Printf("install failed: %v", err)
			win.MessageBox("Network Warden", "The firewall helper couldn't be installed:\n"+err.Error())
			return 1
		}
		openLog()
		log.Printf("installed for %s", sid)
		return 0
	case "uninstall":
		if err := uninstall(); err != nil {
			log.Printf("uninstall failed: %v", err)
			win.MessageBox("Network Warden", "The firewall helper couldn't be removed completely:\n"+err.Error())
			return 1
		}
		log.Printf("uninstalled")
		return 0
	}
	return 2
}

func install(sid string) error {
	if !sidPattern.MatchString(sid) {
		return fmt.Errorf("invalid user %q", sid)
	}
	if !win.IsElevated() {
		return errors.New("administrator rights are needed")
	}
	src, err := os.Executable()
	if err != nil {
		return err
	}
	dir := InstallDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := protectDir(dir); err != nil {
		return fmt.Errorf("securing %s: %w", dir, err)
	}
	if err := os.MkdirAll(DataDir(), 0o755); err != nil {
		return err
	}
	if err := protectDir(DataDir()); err != nil {
		return fmt.Errorf("securing %s: %w", DataDir(), err)
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	dst := filepath.Join(dir, "NetworkWarden.exe")
	if s, err := m.OpenService(ServiceName); err == nil { // update
		s.Control(svc.Stop)
		waitStopped(s)
		s.Delete()
		s.Close()
		time.Sleep(time.Second)
	}
	if err := copyFile(src, dst); err != nil {
		return fmt.Errorf("copying the program: %w", err)
	}
	s, err := m.CreateService(ServiceName, dst, mgr.Config{
		DisplayName: DisplayName, StartType: mgr.StartAutomatic,
		Description: "Performs firewall actions for Network Warden (block or allow apps, close connections). Only accepts requests from the user who installed it. Remove it from Network Warden's Firewall page.",
	}, "--helper", "service", "--user", sid)
	if err != nil {
		return err
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 86400)
	return s.Start()
}

func waitStopped(s *mgr.Service) {
	for i := 0; i < 50; i++ {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func uninstall() error {
	if !win.IsElevated() {
		return errors.New("administrator rights are needed")
	}
	// undo everything first, using the saved state
	srv := &server{}
	srv.load()
	srv.mu.Lock()
	err := srv.restoreAll()
	srv.mu.Unlock()
	m, cerr := mgr.Connect()
	if cerr != nil {
		return cerr
	}
	defer m.Disconnect()
	if s, e := m.OpenService(ServiceName); e == nil {
		s.Control(svc.Stop)
		waitStopped(s)
		if e := s.Delete(); e != nil && err == nil {
			err = e
		}
		s.Close()
	}
	// DNS settings the service couldn't put back (e.g. it wasn't running)
	left := &server{}
	left.load()
	if len(left.st.DNS.Saved) > 0 {
		left.restoreAdapters()
	}
	left.st.DNS.Enabled = false
	left.save()
	time.Sleep(time.Second)
	if err != nil {
		return err // keep the log and state so the problem can be looked at
	}
	closeLog()
	var leftovers []string
	files := []string{statePath(), statePath() + ".tmp", filepath.Join(DataDir(), "helper.log")}
	// downloaded block lists (DNS blocking), then their folder
	for _, pat := range []string{"*.txt", "*.tmp"} {
		m, _ := filepath.Glob(filepath.Join(listsDir(), pat))
		files = append(files, m...)
	}
	files = append(files, listsDir())
	for _, f := range append(files, DataDir(),
		filepath.Join(InstallDir(), "NetworkWarden.exe"), filepath.Join(InstallDir(), "NetworkWarden.exe.new"), InstallDir()) {
		if e := os.Remove(f); e != nil && !os.IsNotExist(e) {
			leftovers = append(leftovers, f)
		}
	}
	if len(leftovers) > 0 {
		return fmt.Errorf("everything was undone, but these files couldn't be deleted: %s", strings.Join(leftovers, ", "))
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	os.Remove(dst)
	return os.Rename(tmp, dst)
}
