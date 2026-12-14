package gui

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"ashgate/internal/version"
	"golang.org/x/sys/windows"
)

func TestTakeoverPolicy(t *testing.T) {
	old := windowOwner{path: `C:\App\ashgate.exe`, version: "0.9.32"}
	for _, tt := range []struct {
		path, v        string
		explicit, want bool
	}{
		{`c:\APP\ashgate.exe`, "0.9.32", true, false},
		{old.path, "0.9.33", false, true},
		{`D:\new.exe`, "0.9.32", true, true},
		{`D:\new.exe`, "0.9.32", false, false},
		{`D:\new.exe`, "0.9.31", true, false},
	} {
		if shouldReplace(old, tt.path, tt.v, tt.explicit) != tt.want {
			t.Fatal(tt)
		}
	}
}

func TestTemporaryLocation(t *testing.T) {
	for path, want := range map[string]bool{
		`C:\TEMP\a.exe`: true, `C:\temp2\a.exe`: false, `C:\Downloads\x\a.exe`: true, `D:\scoped_dir123\a.exe`: true, `D:\App\a.exe`: false,
	} {
		if temporaryLocation(path, `C:\temp`, `C:\Downloads`) != want {
			t.Fatal(path)
		}
	}
}

func TestImageVersion(t *testing.T) {
	path := os.Getenv("ASHGATE_TEST_BUILT_EXE")
	if path == "" {
		t.Skip("requires a local build with winres")
	}
	if v := imageVersion(path); v != version.Version {
		t.Fatalf("file version %q", v)
	}
}

func hiddenTestWindow(t *testing.T, name string) uintptr {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	class, _ := windows.UTF16PtrFromString("STATIC")
	title, _ := windows.UTF16PtrFromString(name)
	h, _, err := pCreateWindowEx.Call(0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)), 0, 0, 0, 10, 10, 0, 0, 0, 0)
	if h == 0 {
		t.Fatal(err)
	}
	t.Cleanup(func() { pDestroyWindow.Call(h) })
	return h
}

// Use a separate process and a random, session-local mutex. Neither Explorer
// nor the installed app, real global events, configs or WFP are involved.
func TestTakeoverTrayOwner(t *testing.T) {
	if name := os.Getenv("ASHGATE_TEST_MUTEX"); name != "" {
		m, exists, err := createInstanceMutex(nil, name)
		if exists || err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(m)
		q := createEvent(eventSDDL, name+"Quit")
		if q == 0 {
			t.Fatal("quit event")
		}
		defer windows.CloseHandle(q)
		hiddenTestWindow(t, name)
		fmt.Println("ready")
		if os.Getenv("ASHGATE_TEST_HANG") == "true" {
			time.Sleep(15 * time.Second)
			return
		}
		if state, err := windows.WaitForSingleObject(q, 15000); err != nil || state != windows.WAIT_OBJECT_0 {
			t.Fatal(state, err)
		}
		return
	}
	for _, hang := range []bool{false, true} {
		t.Run(fmt.Sprint(hang), func(t *testing.T) {
			name := fmt.Sprintf(`Local\AshgateTest-%d-%d`, os.Getpid(), time.Now().UnixNano())
			cmd := exec.Command(os.Args[0], "-test.run=^TestTakeoverTrayOwner$")
			cmd.Dir = t.TempDir()
			cmd.Env = append(os.Environ(), "ASHGATE_TEST_MUTEX="+name, fmt.Sprintf("ASHGATE_TEST_HANG=%t", hang))
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			var signal string
			if _, err = fmt.Fscanln(stdout, &signal); err != nil || signal != "ready" {
				t.Fatal(signal, err)
			}
			oldPID := uint32(cmd.Process.Pid)
			old, err := runningWindow("STATIC", name, func(path string) string {
				if !strings.EqualFold(path, os.Args[0]) {
					return ""
				}
				return "0.9.31"
			})
			if err != nil {
				t.Fatal(err)
			}
			ph := old.process
			defer windows.CloseHandle(ph)
			if pid, e := windows.GetProcessId(ph); e != nil || pid != oldPID {
				t.Fatal(pid, e)
			}
			ptr, _ := windows.UTF16PtrFromString(name + "Quit")
			q, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, ptr)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(q)

			if !shouldReplace(old, os.Args[0], version.Version, true) {
				t.Fatal("no takeover")
			}
			prior, hwnd := shellNotify, tray.hwnd
			defer func() { shellNotify = prior; tray.hwnd = hwnd }()
			icons := map[uintptr]string{old.hwnd: old.version}
			shellNotify = func(msg uint32, n *NotifyIconData) bool {
				if n.UID != 1 {
					t.Fatal("unexpected icon ID")
				}
				switch msg {
				case nimDelete:
					delete(icons, n.HWnd)
				case nimAdd:
					icons[n.HWnd] = windows.UTF16ToString(n.SzTip[:])
				}
				return true
			}
			fail := errors.New("filters unavailable")
			if _, e := stopOwner(old, q, func() error { return fail }, 0, removeOldTray); !errors.Is(e, fail) {
				t.Fatal(e)
			}
			if s, _ := windows.WaitForSingleObject(ph, 0); s != uint32(windows.WAIT_TIMEOUT) {
				t.Fatal("unprotected stop")
			}
			timeout := 5 * time.Second
			if hang {
				timeout = 100 * time.Millisecond
			}
			forced, e := stopOwner(old, q, func() error { return nil }, timeout, removeOldTray)
			if e != nil || forced != hang {
				t.Fatal(forced, e)
			}
			if err = cmd.Wait(); (err != nil) != hang {
				t.Fatal(err)
			}
			if s, _ := windows.WaitForSingleObject(ph, 0); s != windows.WAIT_OBJECT_0 {
				t.Fatal("old process alive")
			}
			m, exists, e := createInstanceMutex(nil, name)
			if e != nil || exists {
				t.Fatal("old mutex retained", e)
			}
			defer windows.CloseHandle(m)
			tray.hwnd = hiddenTestWindow(t, name)
			trayNotify(nimAdd, 1, "Ashgate — Остановлен")
			var owner uint32
			if _, e := windows.GetWindowThreadProcessId(windows.HWND(tray.hwnd), &owner); e != nil || owner != uint32(os.Getpid()) || owner == oldPID {
				t.Fatal(owner, e)
			}
			if len(icons) != 1 || !strings.Contains(icons[tray.hwnd], version.Version) {
				t.Fatalf("tray owners: %v", icons)
			}
		})
	}
}
