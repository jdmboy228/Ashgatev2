//go:build windows

package killswitch

import (
	"context"
	"errors"
	"flag"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"ashgate/internal/logging"
	"ashgate/internal/windivert"
)

// guardBlock blocks the saved targets when the parent dies.
// Tests override it to avoid touching WFP.
var guardBlock = func(state string, targets []string, stats *blockStats) error {
	// Sync reconciles against BFE itself. The previous UI state is irrelevant.
	fw := Firewall{state: state, backend: &wfpBackend{stats: stats, guardMode: true}, stats: stats}
	return fw.Block(targets)
}

// guardStopDriver unloads WinDivert after the targets are blocked.
// Tests override it to avoid touching the real driver.
var guardStopDriver = func() error {
	return windivert.StopDriver()
}

// StartGuard starts a helper process that blocks the saved targets if this
// process exits without calling the returned stop.
func StartGuard(state string) (stop func(), err error) {
	return StartGuardWatch(state, nil)
}

// StartGuardWatch starts the guard process like StartGuard, and invokes
// onUnexpectedExit(pid, waitErr) if the guard process exits before stop() is
// called (for example, when something kills the guard while capture is still
// running).
func StartGuardWatch(state string, onUnexpectedExit func(pid int, err error)) (stop func(), err error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	ev, err := windows.CreateEvent(&sa, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, GuardCommand, "-pid", strconv.Itoa(os.Getpid()), "-handle", strconv.FormatUint(uint64(ev), 10), "-state", state)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:                 true,
		CreationFlags:              windows.CREATE_NO_WINDOW,
		AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(ev)},
	}
	if err := cmd.Start(); err != nil {
		windows.CloseHandle(ev)
		logging.Error(context.Background(), "killswitch", logging.EventKillSwitchGuardStart, "kill switch guard failed to start", err)
		return nil, err
	}
	guardPID := 0
	if cmd.Process != nil {
		guardPID = cmd.Process.Pid
	}
	logging.Info(context.Background(), "killswitch", logging.EventKillSwitchGuardStart, "kill switch guard started",
		"guard_pid", guardPID)
	// Clear inheritance on the parent's copy so unrelated child processes do not
	// accidentally inherit the guard event.
	_ = windows.SetHandleInformation(ev, windows.HANDLE_FLAG_INHERIT, 0)

	var stopped atomic.Bool
	go func() {
		defer logging.Recover(context.Background(), "killswitch.guard-wait")
		waitErr := cmd.Wait()
		if !stopped.Load() && onUnexpectedExit != nil {
			onUnexpectedExit(guardPID, waitErr)
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			stopped.Store(true)
			logging.Info(context.Background(), "killswitch", logging.EventKillSwitchGuardStop, "kill switch guard stopping",
				"guard_pid", guardPID)
			_ = windows.SetEvent(ev)
			windows.CloseHandle(ev)
		})
	}, nil
}

// triggerGuard blocks the saved targets because the parent exited without a
// clean stop, unloads WinDivert, then records the fact in the log.
//
// apply_ms measures strictly the time until the WFP block filters are committed
// (the leak window), excluding WinDivert driver unload which runs afterwards.
//
// The logger is opened lazily here and only here: while the parent is alive
// it keeps ashgate.jsonl open, and a second handle in this process would make
// the parent's rotation (os.Rename) fail. By the time this runs the parent is
// gone, so no other process holds the logs. When a logger already exists (a
// test with its own directory) it is used and left open.
func triggerGuard(parentPID uint32, state string) error {
	start := time.Now()
	targets, loadErr := loadTargets(state)
	fallback := len(targets) == 0
	if fallback {
		targets = New(state).Blocked()
	}
	stats := blockStats{load: time.Since(start), targetsFallback: fallback}
	targetsCount := len(targets)
	// Block first, unload driver and log after: milliseconds must not pass
	// before the traffic is cut off.
	err := guardBlock(state, targets, &stats)
	total := time.Since(start)
	if err == nil && loadErr != nil && stats.added == 0 && stats.reused == 0 {
		err = loadErr
	}
	// A failed transaction never has a successful activation timestamp.
	applyMS := int64(-1)
	if !stats.activeAt.IsZero() {
		applyMS = stats.activeAt.Sub(start).Milliseconds()
	} else if err == nil {
		err = errors.New("guard: missing WFP activation timestamp")
	}

	stopStart := time.Now()
	_ = guardStopDriver()
	driverStopMS := time.Since(stopStart).Milliseconds()

	closeLogger := false
	if logging.Default() == nil {
		if logging.Init(logging.Options{}) == nil {
			closeLogger = true
		}
	}
	if logging.Default() != nil {
		result := "ok"
		if err != nil {
			result = "error"
		}
		logging.Warn(context.Background(), "killswitch", logging.EventKillSwitchGuardTriggered,
			"kill switch guard triggered after parent exit",
			"parent_pid", parentPID,
			"targets_count", targetsCount,
			"apply_ms", applyMS,
			"block_total_ms", total.Milliseconds(),
			"targets_load_us", stats.load.Microseconds(),
			"prepare_us", stats.prepare.Microseconds(),
			"appid_us", stats.appID.Microseconds(),
			"engine_open_us", stats.open.Microseconds(),
			"txn_begin_us", stats.begin.Microseconds(),
			"metadata_us", stats.metadata.Microseconds(),
			"enum_us", stats.enum.Microseconds(),
			"filter_add_us", stats.add.Microseconds(),
			"filter_delete_us", stats.remove.Microseconds(),
			"commit_us", stats.commit.Microseconds(),
			"engine_close_us", stats.close.Microseconds(),
			"state_save_us", stats.save.Microseconds(),
			"legacy_cleanup_us", stats.legacy.Microseconds(),
			"filters_added", stats.added, "filters_reused", stats.reused, "filters_deleted", stats.deleted,
			"permits_seen", stats.permitsSeen, "guard_path", stats.guardPath,
			"rename_retries", stats.renameRetries,
			"driver_stop_ms", driverStopMS,
			"result", result,
			"err", guardLogError(err))
		if closeLogger {
			logging.Flush(2 * time.Second)
			_ = logging.Close()
		}
	}
	return err
}

// Persistence errors may embed filenames. Keep the original error for the caller.
func guardLogError(err error) error {
	var pathErr *os.PathError
	var linkErr *os.LinkError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	if errors.As(err, &linkErr) {
		return linkErr.Err
	}
	return err
}

// RunGuard is the helper's main. It waits for the parent to exit or to
// signal a clean stop. When the parent exits first it blocks the targets.
func RunGuard(args []string) error {
	fs := flag.NewFlagSet(GuardCommand, flag.ContinueOnError)
	pid := fs.Uint("pid", 0, "")
	handle := fs.Uint64("handle", 0, "")
	event := fs.String("event", "", "")
	state := fs.String("state", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pid == 0 || (*handle == 0 && *event == "") || *state == "" {
		return errors.New("killswitch-guard: missing arguments")
	}
	if *handle != 0 {
		ev := windows.Handle(*handle)
		defer windows.CloseHandle(ev)
		if got, err := windows.WaitForSingleObject(ev, 0); err == nil && got == windows.WAIT_OBJECT_0 {
			return nil
		}
		ph, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(*pid))
		if err != nil {
			// Re-check ev in case the parent signalled a clean stop and exited
			// right before OpenProcess ran.
			if got, werr := windows.WaitForSingleObject(ev, 0); werr == nil && got == windows.WAIT_OBJECT_0 {
				return nil
			}
			return triggerGuard(uint32(*pid), *state)
		}
		defer windows.CloseHandle(ph)
		return waitGuard(ev, ph, uint32(*pid), *state)
	}

	ph, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(*pid))
	if err != nil {
		// The parent is already gone: block now.
		return triggerGuard(uint32(*pid), *state)
	}
	defer windows.CloseHandle(ph)
	pname, _ := windows.UTF16PtrFromString(*event)
	ev, err := windows.OpenEvent(windows.SYNCHRONIZE, false, pname)
	if err != nil {
		// If the parent crashed before OpenEvent, Windows closes its handle table
		// shortly before signalling the process object.
		if got, werr := windows.WaitForSingleObject(ph, 100); werr == nil && got == windows.WAIT_OBJECT_0 {
			return triggerGuard(uint32(*pid), *state)
		}
		return err
	}
	defer windows.CloseHandle(ev)
	return waitGuard(ev, ph, uint32(*pid), *state)
}

func waitGuard(ev, ph windows.Handle, parentPID uint32, state string) error {
	// Warm the system DLL without delaying the parent wait or opening a
	// transaction. LazyDLL retries on demand if this best-effort load fails.
	go func() { _ = modFwpuclnt.Load() }()
	got, err := windows.WaitForMultipleObjects([]windows.Handle{ev, ph}, false, windows.INFINITE)
	if err != nil {
		return err
	}
	if got == windows.WAIT_OBJECT_0 {
		return nil // clean stop: Ashgate manages the rules itself
	}
	// Ashgate died: Windows closed its WinDivert handles, the driver stays.
	return triggerGuard(parentPID, state)
}
