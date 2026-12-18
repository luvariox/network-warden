// Package helper is the small elevated Windows service that performs the few
// firewall actions that need administrator rights. The main app stays a normal
// user process and talks to the helper over a named pipe that only the user who
// installed it (and SYSTEM) may open. The helper accepts a fixed list of commands,
// validates every argument, and logs every action.
package helper

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const (
	ServiceName = "NetworkWardenHelper"
	DisplayName = "Network Warden firewall helper"
	PipeName    = `\\.\pipe\NetworkWardenHelper`
	RuleGroup   = "Network Warden"
	RulePrefix  = "Network Warden: "
	Version     = "4" // bump whenever the helper changes, so the app offers an update
)

// Request is one command sent to the helper.
type Request struct {
	Cmd        string     `json:"cmd"` // version | close-tcp | block-app | allow-app | remove-rule | list | strict-on | confirm | strict-off | restore | net-usage | dns-status | dns-stats | dns-check | dns-config | dns-update | dns-on | dns-off | dns-pause
	Path       string     `json:"path,omitempty"`
	Minutes    int        `json:"minutes,omitempty"` // block duration; 0 = permanent
	Rule       string     `json:"rule,omitempty"`
	LocalIP    string     `json:"localIp,omitempty"`
	LocalPort  int        `json:"localPort,omitempty"`
	RemoteIP   string     `json:"remoteIp,omitempty"`
	RemotePort int        `json:"remotePort,omitempty"`
	Allow      []string   `json:"allow,omitempty"`     // strict-on: programs to allow
	RevertSec  int        `json:"revertSec,omitempty"` // strict-on: undo unless confirmed in time
	DNSConfig  *DNSConfig `json:"dnsConfig,omitempty"` // dns-config
	PauseSec   int        `json:"pauseSec,omitempty"`  // dns-pause: 0 = resume
	Name       string     `json:"name,omitempty"`      // dns-check
}

// Rule is a firewall rule created by Network Warden.
type Rule struct {
	Name    string `json:"name"`
	Action  string `json:"action"` // block | allow
	Path    string `json:"path"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires,omitempty"` // unix ms; 0 = permanent
	Strict  bool   `json:"strict,omitempty"`  // part of strict mode's allow-list
}

// Response is the helper's answer.
type Response struct {
	OK            bool         `json:"ok"`
	Error         string       `json:"error,omitempty"`
	Version       string       `json:"version,omitempty"`
	Rules         []Rule       `json:"rules,omitempty"`
	Strict        bool         `json:"strict"`
	PendingRevert int64        `json:"pendingRevert,omitempty"` // unix ms when strict mode reverts unless confirmed
	Usage         []UsageEntry `json:"usage,omitempty"`         // net-usage: bytes per program and remote address since the last call
	Events        uint64       `json:"events,omitempty"`        // net-usage: network events counted
	DNS           *DNSStatus   `json:"dns,omitempty"`
	DNSStats      *DNSStats    `json:"dnsStats,omitempty"`
	Blocked       bool         `json:"blocked,omitempty"` // dns-check
	List          string       `json:"list,omitempty"`    // dns-check: the list that blocks it
}

// Call sends one request to the helper.
func Call(req Request) (*Response, error) {
	timeout := 3 * time.Second
	c, err := winio.DialPipe(PipeName, &timeout)
	if err != nil {
		return nil, errors.New("the firewall helper isn't running")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(60 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return nil, fmt.Errorf("no answer from the helper: %w", err)
	}
	var r Response
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, err
	}
	if !r.OK {
		return &r, errors.New(r.Error)
	}
	return &r, nil
}

// Status describes the helper service.
type Status struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Version   string `json:"version,omitempty"`
	Error     string `json:"error,omitempty"`
	Strict    bool   `json:"strict"`
	Pending   int64  `json:"pendingRevert,omitempty"`
}

// Query reports whether the service exists and runs, without admin rights.
func Query() Status {
	var st Status
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := windows.UTF16PtrFromString(ServiceName)
	h, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return st // not installed
	}
	defer windows.CloseServiceHandle(h)
	st.Installed = true
	var ss windows.SERVICE_STATUS
	if windows.QueryServiceStatus(h, &ss) == nil {
		st.Running = ss.CurrentState == windows.SERVICE_RUNNING
	}
	if st.Running {
		if r, err := Call(Request{Cmd: "version"}); err == nil {
			st.Version, st.Strict, st.Pending = r.Version, r.Strict, r.PendingRevert
		} else {
			st.Error = err.Error()
		}
	}
	return st
}

// InstallDir is where the helper's copy of the program lives (only administrators
// can write there). The location comes from Windows' known-folder API, not from
// environment variables a user could change.
func InstallDir() string {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "Network Warden")
}

// DataDir holds the helper's state and log. It sits inside InstallDir because only
// administrators can create folders under Program Files, so a normal user can't
// prepare it in advance. (Anyone can pre-create a folder under ProgramData and
// would then own it, which could redirect the service's file writes.)
func DataDir() string {
	return filepath.Join(InstallDir(), "data")
}

// CurrentUserSID returns the SID of the user running this process.
func CurrentUserSID() (string, error) {
	t := windows.GetCurrentProcessToken()
	u, err := t.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}
