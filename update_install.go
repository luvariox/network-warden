package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/luvariox/network-warden/internal/store"
)

// Updating in place: the new exe is downloaded only from this project's GitHub
// release, checked against the release's SHA256SUMS.txt, and swapped in next to
// the running one. The old exe is kept as NetworkWarden.exe.old; if the new
// version doesn't start, the old one is put back and started again.

// releaseDownloadPrefix is the only place an update may come from.
var releaseDownloadPrefix = "https://github.com/" + repo + "/releases/download/"

const (
	exeAsset     = "NetworkWarden.exe"
	sumsAsset    = "SHA256SUMS.txt"
	maxExeSize   = 100 << 20
	updateFailed = "update-failed.json"
)

// UpdateProgress is shown on the About page while an update installs.
type UpdateProgress struct {
	State   string `json:"state"` // idle, downloading, verifying, restarting, error
	Version string `json:"version,omitempty"`
	Done    int64  `json:"done"`
	Total   int64  `json:"total"`
	Error   string `json:"error,omitempty"`
}

type updater struct {
	sync.Mutex
	p UpdateProgress
}

func (u *updater) get() UpdateProgress {
	u.Lock()
	defer u.Unlock()
	if u.p.State == "" {
		return UpdateProgress{State: "idle"}
	}
	return u.p
}

func (u *updater) set(f func(p *UpdateProgress)) {
	u.Lock()
	f(&u.p)
	u.Unlock()
}

// validAssetURL accepts only downloads from this project's releases.
func validAssetURL(s, name string) bool {
	return strings.HasPrefix(s, releaseDownloadPrefix) && strings.HasSuffix(s, "/"+name) && !strings.Contains(s[len(releaseDownloadPrefix):], "..")
}

// updateClient follows GitHub's redirect to its download servers and nowhere else.
var updateClient = &http.Client{
	Timeout: 15 * time.Minute,
	CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return errors.New("too many redirects")
		}
		if !allowedDownloadHost(r.URL) {
			return fmt.Errorf("refused redirect to %s", r.URL.Host)
		}
		return nil
	},
}

var allowedDownloadHost = func(u *url.URL) bool {
	h := strings.ToLower(u.Hostname())
	return u.Scheme == "https" && (h == "github.com" || strings.HasSuffix(h, ".githubusercontent.com"))
}

func fetch(u string, limit int64, w io.Writer, progress func(done, total int64)) error {
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("User-Agent", "NetworkWarden/"+appVersion)
	resp, err := updateClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("GitHub answered %s", resp.Status)
	}
	if resp.ContentLength > limit {
		return errors.New("the file is unexpectedly large")
	}
	buf := make([]byte, 64<<10)
	var done int64
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			done += int64(n)
			if done > limit {
				return errors.New("the file is unexpectedly large")
			}
			if _, err := w.Write(buf[:n]); err != nil {
				return err
			}
			if progress != nil {
				progress(done, resp.ContentLength)
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

// expectedHash reads the exe's line from SHA256SUMS.txt.
func expectedHash(sums []byte) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(sums, []byte("\xef\xbb\xbf"))))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == exeAsset && len(f[0]) == 64 {
			if _, err := hex.DecodeString(f[0]); err == nil {
				return strings.ToLower(f[0]), nil
			}
		}
	}
	return "", errors.New("the release has no checksum for " + exeAsset)
}

// downloadUpdate saves the new exe next to the running one as <exe>.new and
// returns its path once its checksum matches.
func (e *Engine) downloadUpdate(info UpdateInfo, exe string) (string, error) {
	if !validAssetURL(info.ExeURL, exeAsset) || !validAssetURL(info.SumsURL, sumsAsset) {
		return "", errors.New("this release has no download for Windows yet; download it from the release page")
	}
	var sums bytes.Buffer
	if err := fetch(info.SumsURL, 64<<10, &sums, nil); err != nil {
		return "", fmt.Errorf("couldn't download the checksum: %w", err)
	}
	want, err := expectedHash(sums.Bytes())
	if err != nil {
		return "", err
	}
	dst := exe + ".new"
	f, err := os.Create(dst)
	if err != nil {
		return "", fmt.Errorf("Network Warden can't write to its own folder (%s), so it can't update itself. Download the new version from the release page instead", filepath.Dir(exe))
	}
	h := sha256.New()
	err = fetch(info.ExeURL, maxExeSize, io.MultiWriter(f, h), func(done, total int64) {
		e.upd.set(func(p *UpdateProgress) { p.Done, p.Total = done, total })
	})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dst)
		return "", fmt.Errorf("the download failed: %w", err)
	}
	e.upd.set(func(p *UpdateProgress) { p.State = "verifying" })
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		os.Remove(dst)
		return "", errors.New("the downloaded file doesn't match the release's checksum, so it was deleted. Nothing was changed")
	}
	if b, err := os.ReadFile(dst); err != nil || len(b) < 2 || b[0] != 'M' || b[1] != 'Z' {
		os.Remove(dst)
		return "", errors.New("the downloaded file isn't a Windows program, so it was deleted")
	}
	return dst, nil
}

// startUpdate checks GitHub again and, if there's a newer version, downloads it
// in the background. restart is called with the verified new exe.
func (e *Engine) startUpdate() error {
	if e.restartForUpdate == nil {
		return errors.New("updating isn't available in this copy")
	}
	switch e.upd.get().State {
	case "downloading", "verifying", "restarting":
		return errors.New("an update is already being installed")
	}
	e.checkUpdate()
	var info UpdateInfo
	json.Unmarshal([]byte(e.store.GetMeta("update")), &info)
	if !info.Available {
		return errors.New("you already have the latest version")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	e.upd.set(func(p *UpdateProgress) { *p = UpdateProgress{State: "downloading", Version: info.Latest} })
	go func() {
		path, err := e.downloadUpdate(info, exe)
		if err != nil {
			log.Printf("update: %v", err)
			e.upd.set(func(p *UpdateProgress) { p.State, p.Error = "error", err.Error() })
			return
		}
		e.upd.set(func(p *UpdateProgress) { p.State = "restarting" })
		e.addEvent(store.Event{Level: "info", Kind: "config", Title: "Installing Network Warden " + info.Latest, Detail: "Downloaded from GitHub and checked against the release's checksum. Restarting…"})
		time.Sleep(1500 * time.Millisecond) // let the page show "restarting"
		e.restartForUpdate(path, info.Latest)
	}()
	return nil
}

// ---------- swap, restart and roll back (runs after the old copy has shut down) ----------

type failedUpdate struct {
	Version string `json:"version"`
	Reason  string `json:"reason"`
	At      int64  `json:"at"`
}

// swapAndRestart puts newExe in place of exe and starts it. started reports
// whether the new copy came up; if it didn't, the old exe is put back and started.
func swapAndRestart(exe, newExe, version, dataDir string, start func(string) (*os.Process, error), started func(*os.Process) bool) error {
	old := exe + ".old"
	os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		os.Remove(newExe)
		start(exe)
		return fmt.Errorf("couldn't move the old version aside: %w", err)
	}
	if err := os.Rename(newExe, exe); err != nil {
		os.Rename(old, exe)
		start(exe)
		return fmt.Errorf("couldn't put the new version in place: %w", err)
	}
	p, err := start(exe)
	if err == nil && started(p) {
		return nil
	}
	reason := "it didn't start"
	if err != nil {
		reason = err.Error()
	} else {
		p.Kill()
		p.Wait()
	}
	failed := exe + ".failed"
	os.Remove(failed)
	os.Rename(exe, failed)
	if err := os.Rename(old, exe); err != nil {
		return fmt.Errorf("the new version didn't start and the old one couldn't be put back: %w", err)
	}
	os.Remove(failed)
	b, _ := json.Marshal(failedUpdate{Version: version, Reason: reason, At: time.Now().UnixMilli()})
	os.WriteFile(filepath.Join(dataDir, updateFailed), b, 0o644)
	start(exe)
	return errors.New("the new version didn't start; the old one was put back")
}

func startExe(path string) (*os.Process, error) {
	cmd := exec.Command(path, "--background")
	cmd.Dir = filepath.Dir(path)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd.Process, nil
}

// cameUp waits until the new copy holds the single-instance lock and has kept
// running for a few seconds (a copy that fails to start exits early).
func cameUp(mutexName string, settle, limit time.Duration) func(*os.Process) bool {
	return func(p *os.Process) bool {
		h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(p.Pid))
		if err != nil {
			return false
		}
		defer windows.CloseHandle(h)
		name, _ := windows.UTF16PtrFromString(mutexName)
		begin, locked := time.Now(), false
		for time.Since(begin) < limit {
			if ev, _ := windows.WaitForSingleObject(h, 500); ev == windows.WAIT_OBJECT_0 {
				return false // exited
			}
			if !locked {
				if m, err := windows.OpenMutex(windows.SYNCHRONIZE, false, name); err == nil {
					windows.CloseHandle(m)
					locked = true
				}
			}
			if locked && time.Since(begin) >= settle {
				return true
			}
		}
		return false
	}
}

// afterStart runs in a freshly started copy: it reports a rolled-back update
// and removes the previous version once this one is clearly running.
func (e *Engine) afterStart() {
	if f := e.afterStartNote(); f != nil {
		e.addEvent(store.Event{Level: "warn", Kind: "config", Title: "Update to " + f.Version + " didn't work, so the previous version was put back",
			Detail: "Reason: " + f.Reason + ". Please report it with “Report a problem”. You can also download the new version by hand from the release page."})
	}
	if exe, err := os.Executable(); err == nil {
		go func() {
			time.Sleep(time.Minute)
			os.Remove(exe + ".old")
			if st := e.upd.get().State; st != "downloading" && st != "verifying" && st != "restarting" {
				os.Remove(exe + ".new")
			}
		}()
	}
}

// afterStartNote reads (once) the note left by a rolled-back update.
func (e *Engine) afterStartNote() *failedUpdate {
	p := filepath.Join(e.dataDir, updateFailed)
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	os.Remove(p)
	var f failedUpdate
	if json.Unmarshal(b, &f) != nil || f.Version == "" {
		return nil
	}
	e.upd.set(func(u *UpdateProgress) {
		*u = UpdateProgress{State: "error", Version: f.Version, Error: "The update to " + f.Version + " didn't start, so this version was put back (" + f.Reason + ")."}
	})
	return &f
}
