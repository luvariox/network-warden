package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidAssetURL(t *testing.T) {
	base := "https://github.com/" + repo + "/releases/download/v2.0.0-beta.3/"
	for u, want := range map[string]bool{
		base + "NetworkWarden.exe": true,
		base + "SHA256SUMS.txt":    false, // wrong name for the exe
		"https://github.com/evil/repo/releases/download/v1/NetworkWarden.exe":   false,
		"http://github.com/" + repo + "/releases/download/v1/NetworkWarden.exe": false,
		base + "../../../x/NetworkWarden.exe":                                   false,
		"https://example.com/NetworkWarden.exe":                                 false,
	} {
		if validAssetURL(u, exeAsset) != want {
			t.Errorf("%s: want %v", u, want)
		}
	}
	for h, want := range map[string]bool{"github.com": true, "objects.githubusercontent.com": true, "release-assets.githubusercontent.com": true,
		"githubusercontent.com.evil.com": false, "evilgithub.com": false} {
		if allowedDownloadHost(&url.URL{Scheme: "https", Host: h}) != want {
			t.Errorf("host %s: want %v", h, want)
		}
	}
	if allowedDownloadHost(&url.URL{Scheme: "http", Host: "github.com"}) {
		t.Error("http allowed")
	}
}

func TestExpectedHash(t *testing.T) {
	h := strings.Repeat("ab", 32)
	if got, err := expectedHash([]byte("\ufeff" + h + "  NetworkWarden.exe\r\n")); err != nil || got != h {
		t.Fatal(got, err)
	}
	if got, err := expectedHash([]byte("zz  other.exe\n" + strings.ToUpper(h) + " *NetworkWarden.exe\n")); err != nil || got != h {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"", h + "  NetworkWarden.exe.bak", "xyz  NetworkWarden.exe", strings.Repeat("zz", 32) + "  NetworkWarden.exe"} {
		if _, err := expectedHash([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// fake release server for the download path
func fakeRelease(t *testing.T, exe []byte, sums string) (*Engine, UpdateInfo, string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/redirect/NetworkWarden.exe"):
			http.Redirect(w, r, "/download/v9/NetworkWarden.exe", http.StatusFound)
		case strings.HasSuffix(r.URL.Path, "/NetworkWarden.exe"):
			w.Write(exe)
		case strings.HasSuffix(r.URL.Path, "/SHA256SUMS.txt"):
			fmt.Fprint(w, sums)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	oldPrefix, oldClient, oldHost := releaseDownloadPrefix, updateClient.Transport, allowedDownloadHost
	releaseDownloadPrefix = srv.URL + "/download/"
	updateClient.Transport = srv.Client().Transport
	allowedDownloadHost = func(u *url.URL) bool { return u.Host == strings.TrimPrefix(srv.URL, "https://") }
	t.Cleanup(func() {
		releaseDownloadPrefix, updateClient.Transport, allowedDownloadHost = oldPrefix, oldClient, oldHost
	})
	dir := t.TempDir()
	cur := filepath.Join(dir, "NetworkWarden.exe")
	os.WriteFile(cur, []byte("MZ old"), 0o755)
	info := UpdateInfo{Available: true, Latest: "9.0.0", ExeURL: srv.URL + "/download/v9/NetworkWarden.exe", SumsURL: srv.URL + "/download/v9/SHA256SUMS.txt"}
	return &Engine{}, info, cur
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestDownloadUpdate(t *testing.T) {
	exe := append([]byte("MZ"), make([]byte, 300000)...)
	e, info, cur := fakeRelease(t, exe, sum(exe)+"  NetworkWarden.exe\n")
	p, err := e.downloadUpdate(info, cur)
	if err != nil || p != cur+".new" {
		t.Fatal(p, err)
	}
	if got := e.upd.get(); got.Done != int64(len(exe)) {
		t.Fatal("progress", got)
	}
	if b, _ := os.ReadFile(cur); string(b) != "MZ old" {
		t.Fatal("running exe was touched")
	}

	// checksum mismatch: deleted, nothing changed
	e, info, cur = fakeRelease(t, exe, strings.Repeat("00", 32)+"  NetworkWarden.exe\n")
	if _, err := e.downloadUpdate(info, cur); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatal(err)
	}
	if _, err := os.Stat(cur + ".new"); !os.IsNotExist(err) {
		t.Fatal("bad download kept")
	}

	// not a Windows program
	txt := []byte("hello")
	e, info, cur = fakeRelease(t, txt, sum(txt)+"  NetworkWarden.exe\n")
	if _, err := e.downloadUpdate(info, cur); err == nil {
		t.Fatal("accepted a non-exe")
	}

	// URLs outside the release are refused before anything is fetched
	e, info, cur = fakeRelease(t, exe, sum(exe)+"  NetworkWarden.exe\n")
	info.ExeURL = "https://example.com/download/v9/NetworkWarden.exe"
	if _, err := e.downloadUpdate(info, cur); err == nil {
		t.Fatal("accepted a foreign URL")
	}

	// a redirect inside the allowed host works; one elsewhere is refused
	e, info, cur = fakeRelease(t, exe, sum(exe)+"  NetworkWarden.exe\n")
	info.ExeURL = strings.Replace(info.ExeURL, "/download/v9/", "/download/redirect/", 1)
	if _, err := e.downloadUpdate(info, cur); err != nil {
		t.Fatal("redirect", err)
	}
	allowedDownloadHost = func(*url.URL) bool { return false }
	if _, err := e.downloadUpdate(info, cur); err == nil {
		t.Fatal("followed a refused redirect")
	}
}

func TestUpdateAssetsFromRelease(t *testing.T) {
	var r struct {
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	json.Unmarshal([]byte(`{"assets":[{"name":"NetworkWarden.exe","browser_download_url":"https://github.com/`+repo+`/releases/download/v2.0.0-beta.2/NetworkWarden.exe"}]}`), &r)
	if len(r.Assets) != 1 || !validAssetURL(r.Assets[0].URL, exeAsset) {
		t.Fatal(r)
	}
}

// TestSwapAndRestart uses real processes: tiny programs built for the test.
func TestSwapAndRestart(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not on PATH")
	}
	dir := t.TempDir()
	build := func(name, src string) string {
		d := filepath.Join(dir, "src-"+name)
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "go.mod"), []byte("module x\ngo 1.21\n"), 0o644)
		os.WriteFile(filepath.Join(d, "main.go"), []byte(src), 0o644)
		out := filepath.Join(dir, name+".exe")
		cmd := exec.Command(gobin, "build", "-o", out, ".")
		cmd.Dir = d
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, b)
		}
		return out
	}
	// a "good" version writes a marker; a "bad" one exits at once
	good := build("good", `package main
import ("os"; "path/filepath"; "time")
func main() { exe, _ := os.Executable(); os.WriteFile(filepath.Join(filepath.Dir(exe), "ran-"+os.Args[1]), nil, 0o644); time.Sleep(20 * time.Second) }`)
	bad := build("bad", `package main
import "os"
func main() { os.Exit(2) }`)
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	copyTo := func(src, dst string) {
		b, _ := os.ReadFile(src)
		if err := os.WriteFile(dst, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	var started []*os.Process
	t.Cleanup(func() {
		for _, p := range started {
			p.Kill()
			p.Wait()
		}
	})
	start := func(p string) (*os.Process, error) {
		cmd := exec.Command(p, "--background")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		started = append(started, cmd.Process)
		return cmd.Process, nil
	}
	alive := func(p *os.Process) bool { // stands in for cameUp: still running after a moment
		done := make(chan struct{})
		go func() { p.Wait(); close(done) }()
		select {
		case <-done:
			return false
		case <-time.After(2 * time.Second):
			return true
		}
	}

	// 1. good update: new exe in place, old kept as .old, new one running
	app := filepath.Join(dir, "app", "NetworkWarden.exe")
	os.MkdirAll(filepath.Dir(app), 0o755)
	copyTo(bad, app) // "old" content (never started in this case)
	oldContent := read(app)
	copyTo(good, app+".new")
	newContent := read(app + ".new")
	if err := swapAndRestart(app, app+".new", "9.0.0", dir, start, alive); err != nil {
		t.Fatal(err)
	}
	if read(app) != newContent || read(app+".old") != oldContent {
		t.Fatal("files not swapped")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(app), "ran---background")); err != nil {
		t.Fatal("new version didn't run")
	}

	// 2. bad update: old version is put back, started again, and the failure recorded
	app2 := filepath.Join(dir, "app2", "NetworkWarden.exe")
	os.MkdirAll(filepath.Dir(app2), 0o755)
	copyTo(good, app2)
	copyTo(bad, app2+".new")
	data := filepath.Join(dir, "data2")
	os.MkdirAll(data, 0o755)
	if err := swapAndRestart(app2, app2+".new", "9.0.1", data, start, alive); err == nil {
		t.Fatal("bad update reported as fine")
	}
	if read(app2) != newContent {
		t.Fatal("old version not put back")
	}
	for _, f := range []string{app2 + ".failed", app2 + ".new"} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatal("left behind:", f)
		}
	}
	var f failedUpdate
	if json.Unmarshal([]byte(read(filepath.Join(data, updateFailed))), &f) != nil || f.Version != "9.0.1" {
		t.Fatal("failure not recorded")
	}
	time.Sleep(500 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(filepath.Dir(app2), "ran---background")); err != nil {
		t.Fatal("old version wasn't started again")
	}

	// 3. the rollback note is shown once by the restarted copy
	e := &Engine{dataDir: data}
	e.afterStartNote()
	if g := e.upd.get(); g.State != "error" || !strings.Contains(g.Error, "9.0.1") {
		t.Fatal(g)
	}
	if _, err := os.Stat(filepath.Join(data, updateFailed)); !os.IsNotExist(err) {
		t.Fatal("note not removed")
	}
}

// TestCameUp checks the real "did the new copy start" test against processes
// that take the single-instance lock, or exit at once.
func TestCameUp(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not on PATH")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\ngo 1.21\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte(`package main
import ("os"; "syscall"; "time"; "unsafe")
func main() {
	if os.Args[1] == "exit" { os.Exit(1) }
	n, _ := syscall.UTF16PtrFromString(os.Args[1])
	syscall.NewLazyDLL("kernel32.dll").NewProc("CreateMutexW").Call(0, 0, uintptr(unsafe.Pointer(n)))
	time.Sleep(30 * time.Second)
}`), 0o644)
	exe := filepath.Join(dir, "p.exe")
	cmd := exec.Command(gobin, "build", "-o", exe, ".")
	cmd.Dir = dir
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	run := func(arg string) *os.Process {
		c := exec.Command(exe, arg)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Process.Kill(); c.Process.Wait() })
		return c.Process
	}
	name := fmt.Sprintf(`Local\NetworkWardenTest-%d`, time.Now().UnixNano())
	if !cameUp(name, 2*time.Second, 10*time.Second)(run(name)) {
		t.Fatal("a copy holding the lock was not seen as started")
	}
	if cameUp(name+"-x", 2*time.Second, 10*time.Second)(run("exit")) {
		t.Fatal("a copy that exited was seen as started")
	}
	// running but never takes the lock: not started (times out)
	if cameUp(name+"-never", 1*time.Second, 3*time.Second)(run(name + "-other")) {
		t.Fatal("a copy without the lock was seen as started")
	}
}
