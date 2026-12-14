package gui

import (
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"ashgate/internal/config"
	"ashgate/internal/killswitch"
	"ashgate/internal/update"
	"ashgate/internal/version"
	"golang.org/x/sys/windows"
)

type windowOwner struct {
	process       windows.Handle
	hwnd          uintptr
	path, version string
}

func shouldReplace(old windowOwner, path, v string, explicit bool) bool {
	if old.version == "" || old.path == "" {
		return false
	}
	cmp := update.Compare(v, old.version)
	return cmp > 0 || cmp == 0 && explicit && !strings.EqualFold(filepath.Clean(path), filepath.Clean(old.path))
}

// Only the GUI owns the tray icon. A service, crash guard or update helper
// may have the very same executable path. Never terminate by image name.
func runningWindow(className, titleText string, readVersion func(string) string) (windowOwner, error) {
	class, _ := windows.UTF16PtrFromString(className)
	title, _ := windows.UTF16PtrFromString(titleText)
	find := user32.NewProc("FindWindowExW")
	var prev uintptr
	for {
		hwnd, _, _ := find.Call(0, prev, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)))
		if hwnd == 0 {
			return windowOwner{}, os.ErrNotExist
		}
		prev = hwnd
		var pid uint32
		if _, err := windows.GetWindowThreadProcessId(windows.HWND(hwnd), &pid); err != nil || pid == uint32(os.Getpid()) {
			continue
		}
		ph, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, pid)
		if err != nil {
			continue
		}
		var buf [32768]uint16
		size := uint32(len(buf))
		var again uint32
		windows.GetWindowThreadProcessId(windows.HWND(hwnd), &again)
		if again == pid && windows.QueryFullProcessImageName(ph, 0, &buf[0], &size) == nil {
			path := windows.UTF16ToString(buf[:size])
			if v := readVersion(path); v != "" {
				return windowOwner{ph, hwnd, path, v}, nil
			}
		}
		windows.CloseHandle(ph)
	}
}

func imageVersion(path string) string {
	info, err := buildinfo.ReadFile(path)
	if err != nil || info.Path != "ashgate/cmd/ashgate" {
		return ""
	}
	n, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || n == 0 || n > 1<<20 {
		return ""
	}
	b := make([]byte, n)
	if windows.GetFileVersionInfo(path, 0, n, unsafe.Pointer(&b[0])) != nil {
		return ""
	}
	var fixed *windows.VS_FIXEDFILEINFO
	if windows.VerQueryValue(unsafe.Pointer(&b[0]), `\`, unsafe.Pointer(&fixed), &n) != nil || fixed == nil || uintptr(n) < unsafe.Sizeof(*fixed) {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", fixed.FileVersionMS>>16, fixed.FileVersionMS&65535, fixed.FileVersionLS>>16)
}

func protectTransfer(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	cfg.KillSwitch = true
	for i := range cfg.Rules {
		cfg.Rules[i].KillSwitch = nil
	}
	targets, missing := killTargets(cfg)
	if len(missing) > 0 {
		return errors.New("не все пути приложений найдены, передача отменена")
	}
	state := killswitch.StatePath(path)
	return killswitch.ProtectTransfer(mergeTargetPaths(targets, killswitch.LoadTargets(state), killswitch.New(state).Blocked()))
}

// Pin the original process object across the timeout, including PID reuse.
// A force stop is allowed only after protection was committed and IPC sent.
func stopOwner(old windowOwner, quit windows.Handle, protect func() error, timeout time.Duration, remove func(uintptr)) (bool, error) {
	if err := protect(); err != nil {
		return false, err
	}
	if err := windows.SetEvent(quit); err != nil {
		return false, err
	}
	state, err := windows.WaitForSingleObject(old.process, uint32(timeout.Milliseconds()))
	if err != nil {
		return false, err
	}
	forced := state == uint32(windows.WAIT_TIMEOUT)
	if forced {
		if err = windows.TerminateProcess(old.process, 1); err != nil {
			// Exit may have won the race with termination.
			if s, _ := windows.WaitForSingleObject(old.process, 0); s != windows.WAIT_OBJECT_0 {
				return false, err
			}
			forced = false
		}
		state, err = windows.WaitForSingleObject(old.process, 5000)
	}
	if err != nil {
		return forced, err
	}
	if state != windows.WAIT_OBJECT_0 {
		return forced, errors.New("предыдущий процесс не завершился")
	}
	remove(old.hwnd)
	return forced, nil
}

func takeOver(path string, explicit bool) (bool, error) {
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	old, err := runningWindow("webview", "Ashgate", imageVersion)
	// The mutex precedes WebView initialization. Allow a simultaneous launch
	// to finish creating its window before falling back to focus-only IPC.
	deadline := time.Now().Add(5 * time.Second)
	for err != nil && time.Now().Before(deadline) && instancePresent() {
		time.Sleep(100 * time.Millisecond)
		old, err = runningWindow("webview", "Ashgate", imageVersion)
	}
	if err != nil {
		return false, nil
	}
	defer windows.CloseHandle(old.process)
	var token windows.Token
	if err = windows.OpenProcessToken(old.process, windows.TOKEN_QUERY, &token); err != nil {
		return false, err
	}
	defer token.Close()
	if !token.IsElevated() {
		return false, nil
	}
	if !shouldReplace(old, exe, version.Version, explicit) {
		return false, nil
	}
	name, _ := windows.UTF16PtrFromString(instanceQuitEvent)
	ev, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, name)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(ev)
	forced, err := stopOwner(old, ev, func() error { return protectTransfer(path) }, 20*time.Second, removeOldTray)
	if err != nil {
		return false, err
	}
	if forced {
		// A hung window may not have written the normal resume marker.
		if err = markResume(path); err != nil {
			return false, err
		}
	}
	return true, nil
}

func temporaryLocation(exe, temp, downloads string) bool {
	dir := filepath.Dir(exe)
	for _, base := range []string{temp, downloads} {
		if base == "" {
			continue
		}
		if rel, err := filepath.Rel(base, dir); err == nil && (rel == "." || filepath.IsLocal(rel)) {
			return true
		}
	}
	for _, part := range strings.Split(strings.ToLower(dir), `\`) {
		if strings.HasPrefix(part, "scoped_dir") {
			return true
		}
	}
	return false
}
