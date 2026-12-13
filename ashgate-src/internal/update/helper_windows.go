package update

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ashgate/internal/killswitch"
	"ashgate/internal/service"
	"golang.org/x/sys/windows"
)

var ErrHandoffCancelled = errors.New("передача обновления отменена")

const readyEnv = "ASHGATE_UPDATE_READY"

// Ready signals the inherited event only after the GUI and any requested
// capture have initialized. A process handle alone cannot prove this.
func Ready() {
	n, err := strconv.ParseUint(os.Getenv(readyEnv), 10, 64)
	if err == nil {
		os.Unsetenv(readyEnv)
		windows.SetEvent(windows.Handle(n))
		windows.CloseHandle(windows.Handle(n))
	}
}

func Resuming() bool { return os.Getenv(readyEnv) != "" }

func launch(cmd *exec.Cmd, timeout time.Duration) (<-chan struct{}, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(ev)
	if err = windows.SetHandleInformation(ev, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		return nil, err
	}
	cmd.Env = append(os.Environ(), readyEnv+"="+fmt.Sprint(uintptr(ev)))
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(ev)}}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return nil, errors.New("процесс завершился при запуске")
		default:
		}
		state, e := windows.WaitForSingleObject(ev, 100)
		if e != nil {
			return done, e
		}
		if state == windows.WAIT_OBJECT_0 {
			select {
			case <-done:
				return nil, errors.New("процесс завершился после запуска")
			case <-time.After(time.Second):
				return done, nil
			}
		}
	}
	return done, errors.New("истекло время ожидания запуска")
}

func Prepare(dir, digest, config string, resume, svc bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	helper := filepath.Join(dir, "apply.exe")
	src, err := os.Open(exe)
	if err != nil {
		return err
	}
	defer src.Close()
	f, err := os.OpenFile(helper, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, src)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	cmd := exec.Command(helper, "apply-update", strconv.Itoa(os.Getpid()), digest, config, strconv.FormatBool(resume), strconv.FormatBool(svc))
	cmd.Dir = dir
	return confirmHelper(cmd, dir, digest, 20*time.Second)
}

func confirmHelper(cmd *exec.Cmd, dir, digest string, timeout time.Duration) error {
	done, err := launch(cmd, timeout)
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "confirmed"), []byte(digest), 0600)
	}
	if done == nil {
		return err // launch failed or the child has already exited
	}
	if err != nil {
		// Only stop our unconfirmed helper. The installed GUI has its own
		// graceful shutdown and rollback protocol.
		if killErr := cmd.Process.Kill(); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
			go removeExitedHelper(done, dir)
			return errors.Join(err, killErr)
		}
		<-done // release the mapped image before Job.Apply removes staging
		return err
	}
	// Normally the parent exits first. If it hangs and the helper times out,
	// the still-running parent can unlink the image once Windows releases it.
	go removeExitedHelper(done, dir)
	return nil
}

func removeExitedHelper(done <-chan struct{}, dir string) {
	<-done
	os.Remove(filepath.Join(dir, "apply.exe"))
	os.Remove(dir) // only if empty
}

func verifyFile(path, digest string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != digest {
		return errors.New("файл обновления изменился после проверки")
	}
	return nil
}

// RunHelper accepts no target path. Its location determines the installation.
// The original process remains alive until the helper holds its process handle.
func RunHelper(args []string, quit func()) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	root := filepath.Dir(dir)
	live := filepath.Join(root, "ashgate.exe")
	staged := filepath.Join(dir, "new.exe")
	if len(args) != 5 || !Resuming() || !windows.GetCurrentProcessToken().IsElevated() || filepath.Base(exe) != "apply.exe" || !strings.HasPrefix(filepath.Base(dir), ".ashgate-") || !protected(dir) || !protected(root) || !protected(live) {
		return errors.New("небезопасный путь обновления")
	}
	pid, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil {
		return err
	}
	ph, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ph)
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	if windows.QueryFullProcessImageName(ph, 0, &buf[0], &size) != nil || !strings.EqualFold(windows.UTF16ToString(buf), live) {
		return errors.New("не удалось подтвердить процесс Ashgate")
	}
	if err = verifyFile(staged, args[1]); err != nil {
		return err
	}
	// Give the installed image the same read/execute permissions as its predecessor.
	sd, err := windows.GetNamedSecurityInfo(live, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	owner, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	if err = windows.SetNamedSecurityInfo(staged, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, acl, nil); err != nil {
		return err
	}
	svc, err := ActiveService(live, args[2])
	if err != nil || svc != (args[4] == "true") {
		return errors.New("состояние службы Ashgate изменилось")
	}
	defer func() {
		for _, p := range []string{staged, filepath.Join(dir, "confirmed"), filepath.Join(dir, "previous.exe"), exe, dir} {
			if e := os.Remove(p); e != nil && !os.IsNotExist(e) {
				name, _ := windows.UTF16PtrFromString(p)
				windows.MoveFileEx(name, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
			}
		}
	}()
	Ready()
	if state, e := windows.WaitForSingleObject(ph, 60000); e != nil || state != windows.WAIT_OBJECT_0 {
		return ErrHandoffCancelled
	}
	if confirmation, e := os.ReadFile(filepath.Join(dir, "confirmed")); e != nil || string(confirmation) != args[1] {
		return ErrHandoffCancelled
	}
	argv := []string{"gui", "-config", args[2]}
	if args[3] == "true" {
		argv = append(argv, "--autostart")
	}
	start := func() error {
		if svc {
			if e := service.Start(); e != nil {
				if active, qerr := ActiveService(live, args[2]); qerr != nil || active {
					return errStillRunning
				}
				return e
			}
			return nil
		}
		cmd := exec.Command(live, argv...)
		cmd.Dir = root
		done, e := launch(cmd, 60*time.Second)
		if done != nil && e != nil {
			quit()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				return errStillRunning
			}
		}
		return e
	}
	if svc {
		if err = service.Stop(); err != nil {
			return fmt.Errorf("не удалось остановить службу Ashgate: %w", err)
		}
	}
	if err = verifyFile(staged, args[1]); err == nil {
		err = replace(dir, start)
	}
	if errors.Is(err, errRollback) {
		return err
	}
	if err != nil && !errors.Is(err, errStillRunning) {
		if e := start(); e != nil {
			return fmt.Errorf("%w. Не удалось повторно запустить Ashgate: %v", err, e)
		}
	}
	if svc && !errors.Is(err, errStillRunning) {
		if active, e := ActiveService(live, args[2]); e == nil && active {
			if e = killswitch.New(killswitch.StatePath(args[2])).Unblock(); e != nil {
				return fmt.Errorf("служба запущена, не удалось снять временную блокировку: %w", e)
			}
		}
	}
	return err
}
