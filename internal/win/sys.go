package win

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	user32         = windows.NewLazySystemDLL("user32.dll")
	shell32        = windows.NewLazySystemDLL("shell32.dll")
	pMessageBoxW   = user32.NewProc("MessageBoxW")
	pShellExecuteW = shell32.NewProc("ShellExecuteW")
)

// OpenURL opens a URL, file or folder with its default handler.
func OpenURL(u string) {
	verb, _ := windows.UTF16PtrFromString("open")
	p, _ := windows.UTF16PtrFromString(u)
	pShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(p)), 0, 0, 1)
}

// RunElevated starts exe with args through the UAC prompt ("runas").
func RunElevated(exe, args string) error {
	verb, _ := windows.UTF16PtrFromString("runas")
	e, _ := windows.UTF16PtrFromString(exe)
	a, _ := windows.UTF16PtrFromString(args)
	r, _, err := pShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(e)), uintptr(unsafe.Pointer(a)), 0, 0)
	if r <= 32 {
		return err
	}
	return nil
}

// MessageBox shows a warning dialog.
func MessageBox(title, text string) {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(text)
	pMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x30)
}

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

// SetAutostart adds or removes a per-user "run at sign-in" entry.
func SetAutostart(name string, on bool, args string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !on {
		// only remove our own entry: another copy (e.g. portable) may own it
		if !AutostartEnabled(name) {
			return nil
		}
		if err := k.DeleteValue(name); err != nil && err != registry.ErrNotExist {
			return err
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	v := `"` + exe + `"`
	if args != "" {
		v += " " + args
	}
	return k.SetStringValue(name, v)
}

// AutostartEnabled reports whether the run entry points at this executable.
func AutostartEnabled(name string) bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if err != nil {
		return false
	}
	exe, _ := os.Executable()
	return strings.HasPrefix(strings.ToLower(v), strings.ToLower(`"`+exe+`"`))
}

// IsElevated reports whether the current process runs with administrator rights.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// HiddenCommand prepares a console command that doesn't flash a window.
func HiddenCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	return c
}

// ConnectionCost asks Windows whether the internet connection is metered
// (mobile data, a phone hotspot or a network the user marked as metered).
// Returns "unrestricted", "fixed", "variable" or "unknown".
func ConnectionCost() string {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	script := `$p=[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile();if($p){$p.GetConnectionCost().NetworkCostType}else{'none'}`
	out, err := HiddenCommand(ctx, filepath.Join(windowsDir(), `System32\WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return "unknown"
	}
	switch strings.ToLower(strings.TrimSpace(string(out))) {
	case "unrestricted":
		return "unrestricted"
	case "fixed":
		return "fixed"
	case "variable":
		return "variable"
	}
	return "unknown"
}

// ComputerName returns the PC's name.
func ComputerName() string {
	n, _ := os.Hostname()
	return n
}

// windowsDir comes from the system, not from an environment variable.
func windowsDir() string {
	if d, err := windows.GetSystemWindowsDirectory(); err == nil && d != "" {
		return d
	}
	return `C:\Windows`
}
