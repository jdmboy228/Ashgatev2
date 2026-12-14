//go:build windows

package killswitch

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"ashgate/internal/logging"
)

func TestGuardTestHelperProcess(t *testing.T) {
	if os.Getenv("ASHGATE_GUARD_TEST_HELPER") != "1" {
		return
	}
	switch os.Getenv("ASHGATE_GUARD_TEST_MODE") {
	case "exit":
		os.Exit(0)
	case "sleep":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "wait-event":
		hVal, err := strconv.ParseUint(os.Getenv("ASHGATE_GUARD_TEST_HANDLE"), 10, 64)
		if err != nil {
			os.Exit(2)
		}
		ev := windows.Handle(hVal)
		defer windows.CloseHandle(ev)
		got, err := windows.WaitForSingleObject(ev, 5000)
		if err != nil || got != windows.WAIT_OBJECT_0 {
			os.Exit(3)
		}
		os.Exit(0)
	default:
		os.Exit(1)
	}
}

func spawnGuardTestHelper(t *testing.T, mode string, extraEnv []string, inherit ...windows.Handle) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestGuardTestHelperProcess$")
	env := append(os.Environ(), "ASHGATE_GUARD_TEST_HELPER=1", "ASHGATE_GUARD_TEST_MODE="+mode)
	env = append(env, extraEnv...)
	cmd.Env = env
	if len(inherit) > 0 {
		hs := make([]syscall.Handle, len(inherit))
		for i, h := range inherit {
			hs[i] = syscall.Handle(h)
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:                 true,
			CreationFlags:              windows.CREATE_NO_WINDOW,
			AdditionalInheritedHandles: hs,
		}
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

func hookGuardAction(t *testing.T) *int {
	t.Helper()
	var calls int
	oldBackend := newGuardBackend
	oldStop := guardStopDriver
	newGuardBackend = func() Backend {
		return &mockBackend{filterSync: func(paths []string) ([]string, error) { calls++; return paths, nil }}
	}
	guardStopDriver = func() error { return nil }
	t.Cleanup(func() {
		newGuardBackend = oldBackend
		guardStopDriver = oldStop
	})
	return &calls
}

// initGuardLogging installs a process logger in a temp directory, so
// triggerGuard writes its record there and never to the user's real logs.
func initGuardLogging(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := logging.Init(logging.Options{Dir: dir, FlushInterval: 5 * time.Millisecond}); err != nil {
		t.Fatalf("logging.Init: %v", err)
	}
	logging.Levels().SetLevel(slog.LevelDebug)
	logging.Levels().SetComponents(nil)
	t.Cleanup(func() {
		logging.Flush(5 * time.Second)
		_ = logging.Close()
	})
	return dir
}

// readGuardLog flushes and decodes ashgate.jsonl from dir.
func readGuardLog(t *testing.T, dir string) []map[string]any {
	t.Helper()
	logging.Flush(5 * time.Second)
	data, err := os.ReadFile(filepath.Join(dir, "ashgate.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read ashgate.jsonl: %v", err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line: %v: %q", err, line)
		}
		out = append(out, rec)
	}
	return out
}

func triggeredRecords(recs []map[string]any) []map[string]any {
	var out []map[string]any
	for _, rec := range recs {
		if rec["event"] == logging.EventKillSwitchGuardTriggered {
			out = append(out, rec)
		}
	}
	return out
}

func TestRunGuardInheritedHandleParentCrashTriggersBlock(t *testing.T) {
	initGuardLogging(t)
	state := filepath.Join(t.TempDir(), "killswitch.json")

	// Case 1: parent exited before RunGuard opens its PID, event unsignaled.
	calls := hookGuardAction(t)
	cmd1 := spawnGuardTestHelper(t, "sleep", nil)
	pid1 := cmd1.Process.Pid
	_ = cmd1.Process.Kill()
	_ = cmd1.Wait()
	ev1, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = RunGuard([]string{
		"-pid", strconv.Itoa(pid1),
		"-handle", strconv.FormatUint(uint64(ev1), 10),
		"-state", state,
	})
	if err != nil {
		t.Fatalf("RunGuard after dead parent: %v", err)
	}
	if *calls != 1 {
		t.Fatalf("guardAction calls = %d, want 1", *calls)
	}

	// Case 2: parent dies while RunGuard is waiting.
	*calls = 0
	cmd2 := spawnGuardTestHelper(t, "sleep", nil)
	pid2 := cmd2.Process.Pid
	ev2, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = cmd2.Process.Kill()
		_ = cmd2.Wait()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- RunGuard([]string{
			"-pid", strconv.Itoa(pid2),
			"-handle", strconv.FormatUint(uint64(ev2), 10),
			"-state", state,
		})
	}()
	time.Sleep(30 * time.Millisecond)
	_ = cmd2.Process.Kill()
	_ = cmd2.Wait()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunGuard while waiting: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunGuard did not return after parent exited")
	}
	if *calls != 1 {
		t.Fatalf("guardAction calls = %d, want 1", *calls)
	}
}

func TestRunGuardInheritedHandleCleanStopDoesNotBlock(t *testing.T) {
	state := filepath.Join(t.TempDir(), "killswitch.json")
	calls := hookGuardAction(t)

	// Clean stop signaled even if parent has already exited.
	cmd1 := spawnGuardTestHelper(t, "exit", nil)
	pid1 := cmd1.Process.Pid
	_ = cmd1.Wait()
	ev1, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := RunGuard([]string{
		"-pid", strconv.Itoa(pid1),
		"-handle", strconv.FormatUint(uint64(ev1), 10),
		"-state", state,
	}); err != nil {
		t.Fatalf("RunGuard clean stop (exited parent): %v", err)
	}
	if *calls != 0 {
		t.Fatalf("guardAction calls = %d, want 0", *calls)
	}

	// Clean stop signaled while parent is still alive.
	cmd2 := spawnGuardTestHelper(t, "sleep", nil)
	defer func() {
		_ = cmd2.Process.Kill()
		_ = cmd2.Wait()
	}()
	ev2, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := RunGuard([]string{
		"-pid", strconv.Itoa(cmd2.Process.Pid),
		"-handle", strconv.FormatUint(uint64(ev2), 10),
		"-state", state,
	}); err != nil {
		t.Fatalf("RunGuard clean stop (live parent): %v", err)
	}
	if *calls != 0 {
		t.Fatalf("guardAction calls = %d, want 0", *calls)
	}
}

func TestRunGuardMissingNamedEventWithExitedParentTriggersBlock(t *testing.T) {
	initGuardLogging(t)
	state := filepath.Join(t.TempDir(), "killswitch.json")
	calls := hookGuardAction(t)

	// Keep cmd.Process open so OpenProcess succeeds on the exited process while
	// OpenEvent fails because the named event does not exist.
	cmd := spawnGuardTestHelper(t, "exit", nil)
	defer func() { _ = cmd.Wait() }()
	// Poll until the child has actually exited (still tracked by cmd.Process).
	ph, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
	if err == nil {
		_, _ = windows.WaitForSingleObject(ph, 3000)
		_ = windows.CloseHandle(ph)
	}

	missing := fmt.Sprintf(`Local\AshgateMissingGuard-%d-%d`, os.Getpid(), time.Now().UnixNano())
	if err := RunGuard([]string{
		"-pid", strconv.Itoa(cmd.Process.Pid),
		"-event", missing,
		"-state", state,
	}); err != nil {
		t.Fatalf("RunGuard legacy missing event after parent exit: %v", err)
	}
	if *calls != 1 {
		t.Fatalf("guardAction calls = %d, want 1", *calls)
	}
}

// An emergency block writes exactly one WARN with the schema v1 fields the
// diagnostic summary relies on.
func TestTriggerGuardLogsTriggered(t *testing.T) {
	dir := initGuardLogging(t)
	state := filepath.Join(t.TempDir(), "killswitch.json")
	targets := []string{`C:\Apps\one.exe`, `C:\Apps\two.exe`}
	if err := SaveTargets(state, targets); err != nil {
		t.Fatal(err)
	}
	oldBackend := newGuardBackend
	oldStop := guardStopDriver
	newGuardBackend = func() Backend { return &mockBackend{} }
	guardStopDriver = func() error { return nil }
	t.Cleanup(func() {
		newGuardBackend = oldBackend
		guardStopDriver = oldStop
	})

	const parentPID = 4242
	if err := triggerGuard(parentPID, state); err != nil {
		t.Fatalf("triggerGuard: %v", err)
	}

	recs := triggeredRecords(readGuardLog(t, dir))
	if len(recs) != 1 {
		t.Fatalf("killswitch.guard.triggered records = %d, want 1", len(recs))
	}
	rec := recs[0]
	if rec["level"] != "WARN" {
		t.Errorf("level = %v, want WARN", rec["level"])
	}
	if got, _ := rec["parent_pid"].(float64); got != parentPID {
		t.Errorf("parent_pid = %v, want %d", rec["parent_pid"], parentPID)
	}
	if got, _ := rec["targets_count"].(float64); got != float64(len(targets)) {
		t.Errorf("targets_count = %v, want %d", rec["targets_count"], len(targets))
	}
	if got, ok := rec["apply_ms"].(float64); !ok || got < 0 {
		t.Errorf("apply_ms = %v, want a non-negative number", rec["apply_ms"])
	}
	if rec["result"] != "ok" {
		t.Errorf("result = %v, want ok", rec["result"])
	}
	if _, ok := rec["err"]; ok {
		t.Errorf("err = %v on success, want no err field", rec["err"])
	}
}

// A failed block is still recorded, with result=error and the error text.
func TestTriggerGuardLogsError(t *testing.T) {
	dir := initGuardLogging(t)
	state := filepath.Join(t.TempDir(), "killswitch.json")
	if err := SaveTargets(state, []string{`C:\Apps\one.exe`}); err != nil {
		t.Fatal(err)
	}
	blockErr := errors.New("wfp failed")
	oldBackend := newGuardBackend
	oldStop := guardStopDriver
	newGuardBackend = func() Backend { return &mockBackend{syncErr: blockErr} }
	guardStopDriver = func() error { return nil }
	t.Cleanup(func() {
		newGuardBackend = oldBackend
		guardStopDriver = oldStop
	})

	if err := triggerGuard(7, state); !errors.Is(err, blockErr) {
		t.Fatalf("triggerGuard returned %v, want %v", err, blockErr)
	}

	recs := triggeredRecords(readGuardLog(t, dir))
	if len(recs) != 1 {
		t.Fatalf("killswitch.guard.triggered records = %d, want 1", len(recs))
	}
	rec := recs[0]
	if rec["result"] != "error" {
		t.Errorf("result = %v, want error", rec["result"])
	}
	if rec["err"] != blockErr.Error() {
		t.Errorf("err = %v, want %q", rec["err"], blockErr.Error())
	}
}

// A clean stop signals the guard event; it must not log a trigger.
func TestRunGuardCleanStopDoesNotLogTriggered(t *testing.T) {
	dir := initGuardLogging(t)
	state := filepath.Join(t.TempDir(), "killswitch.json")
	if err := SaveTargets(state, []string{`C:\Apps\one.exe`}); err != nil {
		t.Fatal(err)
	}
	calls := hookGuardAction(t)

	ev, err := windows.CreateEvent(nil, 1, 1, nil) // already signaled
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(ev)
	if err := RunGuard([]string{
		"-pid", "999999",
		"-handle", strconv.FormatUint(uint64(ev), 10),
		"-state", state,
	}); err != nil {
		t.Fatalf("RunGuard clean stop: %v", err)
	}
	if *calls != 0 {
		t.Fatalf("guardAction calls = %d, want 0", *calls)
	}
	if recs := triggeredRecords(readGuardLog(t, dir)); len(recs) != 0 {
		t.Fatalf("clean stop logged %d killswitch.guard.triggered records", len(recs))
	}
}

func TestStartGuardHandleInheritanceWorks(t *testing.T) {
	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	ev, err := windows.CreateEvent(&sa, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := spawnGuardTestHelper(
		t,
		"wait-event",
		[]string{"ASHGATE_GUARD_TEST_HANDLE=" + strconv.FormatUint(uint64(ev), 10)},
		ev,
	)
	_ = windows.SetHandleInformation(ev, windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetEvent(ev)
	_ = windows.CloseHandle(ev)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child failed waiting on inherited guard event: %v", err)
	}
}

// apply_ms must measure only the WFP block duration (the leak window), not
// the WinDivert driver unload wait that runs after traffic is already blocked.
func TestTriggerGuardApplyMSExcludesDriverStop(t *testing.T) {
	dir := initGuardLogging(t)
	state := filepath.Join(t.TempDir(), "killswitch.json")
	if err := SaveTargets(state, []string{`C:\Apps\one.exe`}); err != nil {
		t.Fatal(err)
	}
	oldBackend := newGuardBackend
	oldStop := guardStopDriver
	newGuardBackend = func() Backend { return &mockBackend{} }
	guardStopDriver = func() error {
		time.Sleep(180 * time.Millisecond)
		return nil
	}
	t.Cleanup(func() {
		newGuardBackend = oldBackend
		guardStopDriver = oldStop
	})

	if err := triggerGuard(1234, state); err != nil {
		t.Fatalf("triggerGuard: %v", err)
	}
	recs := triggeredRecords(readGuardLog(t, dir))
	if len(recs) != 1 {
		t.Fatalf("records = %d, want 1", len(recs))
	}
	applyMS, _ := recs[0]["apply_ms"].(float64)
	driverStopMS, _ := recs[0]["driver_stop_ms"].(float64)
	if applyMS >= 100 {
		t.Errorf("apply_ms = %.0f, want < 100 (must not include StopDriver wait)", applyMS)
	}
	if driverStopMS < 150 {
		t.Errorf("driver_stop_ms = %.0f, want >= 150", driverStopMS)
	}
}

type slowGuardCleanup struct{ mockBackend }

func (b *slowGuardCleanup) CleanLegacy() error {
	time.Sleep(250 * time.Millisecond)
	return b.mockBackend.CleanLegacy()
}

func TestGuardTimesSyncSeparatelyFromPersistenceAndCleanup(t *testing.T) {
	dir := initGuardLogging(t)
	state := filepath.Join(t.TempDir(), "killswitch.json")
	target := `C:\Apps\one.exe`
	if err := SaveTargets(state, []string{target}); err != nil {
		t.Fatal(err)
	}
	oldBackend, oldStop := newGuardBackend, guardStopDriver
	defer func() { newGuardBackend, guardStopDriver = oldBackend, oldStop }()
	b := &slowGuardCleanup{}
	b.filterSync = func(paths []string) ([]string, error) {
		time.Sleep(30 * time.Millisecond)
		return paths, nil
	}
	newGuardBackend = func() Backend { return b }
	guardStopDriver = func() error { return nil }
	if err := triggerGuard(1, state); err != nil {
		t.Fatal(err)
	}
	recs := triggeredRecords(readGuardLog(t, dir))
	if len(recs) != 1 {
		t.Fatal("missing guard record")
	}
	apply, _ := recs[0]["apply_ms"].(float64)
	post, _ := recs[0]["post_apply_ms"].(float64)
	if apply < 30 || apply >= 250 || post < 250 {
		t.Fatalf("apply=%v post=%v", apply, post)
	}
	if got := NewWithBackend(state, b).Blocked(); len(got) != 1 || got[0] != target || b.legacyCalls != 1 {
		t.Fatalf("persisted=%v cleanup=%d", got, b.legacyCalls)
	}
}
