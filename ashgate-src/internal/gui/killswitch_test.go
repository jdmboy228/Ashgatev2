package gui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/killswitch"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/probe"
	rt "ashgate/internal/runtime"
	"ashgate/internal/vless"
)

// When capture fails, the targets saved for the guard are blocked at once,
// before the session's teardown and a new search for the programs.
func TestBlockNowUsesSavedTargets(t *testing.T) {
	dir := t.TempDir()
	var lines []string
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(l string) error {
		lines = append(lines, l)
		return nil
	})
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}
	c := newController(filepath.Join(dir, "config.json"), cfg, nil, hooks{firewall: fw})
	c.ksMu.Lock()
	err := c.saveTargetsLocked([]string{`C:\Apps\app.exe`, `C:\Apps\child.exe`})
	c.ksMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	c.blockNow()
	if got := fw.Blocked(); len(got) != 0 {
		t.Fatalf("blocked %v without the kill switch", got)
	}
	c.mu.Lock()
	c.cfg.KillSwitch = true
	c.mu.Unlock()
	c.blockNow()
	if got := strings.Join(fw.Blocked(), "|"); got != `C:\Apps\app.exe|C:\Apps\child.exe` {
		t.Fatalf("blocked %s (netsh %v)", got, lines)
	}
}

func TestSyncKillUnblocksOrphanedRulesAndRetriesErrors(t *testing.T) {
	dir := t.TempDir()
	var deleteCalls int
	var deleteErr error
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(l string) error {
		if strings.Contains(l, "delete rule") {
			deleteCalls++
			return deleteErr
		}
		return nil
	})
	if len(fw.Blocked()) != 0 {
		t.Fatalf("expected empty initial state, got %v", fw.Blocked())
	}

	cfg := config.Default()
	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		hooks:    hooks{firewall: fw},
	}

	// First syncKill fails netsh: must return error, record ksErr and NOT mark ksClean.
	deleteErr = errors.New("netsh: exit status 1: access denied")
	if err := c.syncKill(); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("first syncKill err = %v, want access denied", err)
	}
	if deleteCalls != 1 {
		t.Fatalf("deleteCalls = %d, want 1", deleteCalls)
	}
	if c.ksErr == "" || c.ksClean {
		t.Fatalf("ksErr=%q ksClean=%v after failed unblock", c.ksErr, c.ksClean)
	}

	// Second syncKill retries Unblock even with empty killswitch.json.
	deleteErr = nil
	if err := c.syncKill(); err != nil {
		t.Fatalf("second syncKill err = %v, want nil", err)
	}
	if deleteCalls != 2 {
		t.Fatalf("deleteCalls = %d, want 2 (retry after error)", deleteCalls)
	}
	if c.ksErr != "" || !c.ksClean {
		t.Fatalf("ksErr=%q ksClean=%v after successful unblock", c.ksErr, c.ksClean)
	}

	// Subsequent syncKill while still clean does not spam netsh.
	c.syncKill()
	if deleteCalls != 2 {
		t.Fatalf("deleteCalls = %d, want 2 while already clean", deleteCalls)
	}
}

func TestSyncKillDoesNotUnblockOnGuardOrSaveFailure(t *testing.T) {
	dir := t.TempDir()
	var unblockCalls int
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(l string) error {
		if strings.Contains(l, "delete rule") && !strings.Contains(l, "program=") {
			unblockCalls++
		}
		return nil
	})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	sessDone := make(chan struct{})
	t.Cleanup(func() { close(sessDone) })
	sess := rt.NewFakeSession(func() {}, sessDone)

	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		hooks:    hooks{firewall: fw},
	}

	// Initially stopped: kill switch blocks app.exe.
	c.syncKill()
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("initial blocked = %v, want [C:\\Apps\\app.exe]", got)
	}

	// Capture starts running, but guard fails: must NOT call Unblock().
	c.sess = sess
	c.hooks.guard = func(string) (func(), error) {
		return nil, errors.New("guard spawn failed")
	}
	c.syncKill()
	if unblockCalls != 0 {
		t.Fatalf("unblockCalls = %d after guard failure, want 0", unblockCalls)
	}
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("blocked = %v after guard failure, want rule preserved", got)
	}
	if c.ksClean || !strings.Contains(c.ksErr, "guard spawn failed") {
		t.Fatalf("ksClean=%v ksErr=%q after guard failure", c.ksClean, c.ksErr)
	}

	// saveTargets fails: must NOT call Unblock().
	oldSave := saveTargets
	saveTargets = func(string, []string) error { return errors.New("disk full") }
	t.Cleanup(func() { saveTargets = oldSave })
	c.ksSaved = ""
	c.hooks.guard = func(string) (func(), error) { return func() {}, nil }
	c.syncKill()
	if unblockCalls != 0 {
		t.Fatalf("unblockCalls = %d after saveTargets failure, want 0", unblockCalls)
	}
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("blocked = %v after saveTargets failure, want rule preserved", got)
	}
	if c.ksClean || !strings.Contains(c.ksErr, "disk full") {
		t.Fatalf("ksClean=%v ksErr=%q after saveTargets failure", c.ksClean, c.ksErr)
	}

	// saveTargets succeeds and guard returns ErrUnsupported: Unblock() IS allowed.
	saveTargets = oldSave
	c.ksSaved = ""
	c.hooks.guard = func(string) (func(), error) { return nil, killswitch.ErrUnsupported }
	c.syncKill()
	if unblockCalls != 1 {
		t.Fatalf("unblockCalls = %d with ErrUnsupported guard, want 1", unblockCalls)
	}
	if got := fw.Blocked(); len(got) != 0 {
		t.Fatalf("blocked = %v after ErrUnsupported guard unblock, want empty", got)
	}
	if !c.ksClean || c.ksErr != "" {
		t.Fatalf("ksClean=%v ksErr=%q after ErrUnsupported guard unblock", c.ksClean, c.ksErr)
	}
}

// A closing controller keeps the kill switch even while a session is still
// Running: a start() that slipped past the closed check must not unblock.
func TestSyncKillKeepsBlockWhenClosed(t *testing.T) {
	dir := t.TempDir()
	var unblockCalls int
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(l string) error {
		if strings.Contains(l, "delete rule") && !strings.Contains(l, "program=") {
			unblockCalls++
		}
		return nil
	})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	sessDone := make(chan struct{})
	t.Cleanup(func() { close(sessDone) })
	sess := rt.NewFakeSession(func() {}, sessDone)

	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		hooks: hooks{firewall: fw, guard: func(string) (func(), error) {
			return nil, killswitch.ErrUnsupported
		}},
	}
	c.sess = sess

	// A running session normally lifts the block.
	c.syncKill()
	if got := fw.Blocked(); len(got) != 0 {
		t.Fatalf("running session left %v blocked, want none", got)
	}
	if unblockCalls == 0 {
		t.Fatal("running session did not unblock")
	}

	// Once closed, the same running session must block, not unblock.
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	unblockCalls = 0
	c.syncKill()
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("closed controller blocked = %v, want [C:\\Apps\\app.exe]", got)
	}
	if unblockCalls != 0 {
		t.Fatalf("closed controller called Unblock %d times, want 0", unblockCalls)
	}

	// An ordinary stop (stopping=true, not closed) still blocks too.
	c.mu.Lock()
	c.closed = false
	c.stopping = true
	c.mu.Unlock()
	if err := fw.Unblock(); err != nil {
		t.Fatal(err)
	}
	c.syncKill()
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("stopping controller blocked = %v, want [C:\\Apps\\app.exe]", got)
	}
}

func TestBlockNowPreservesActiveRulesAndFallsBackWhenTargetsEmpty(t *testing.T) {
	dir := t.TempDir()
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(string) error { return nil })
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		hooks:    hooks{firewall: fw},
	}

	// (a) Targets file is missing, but firewall already blocks app.exe: blockNow must NOT wipe it.
	if err := fw.Block([]string{`C:\Apps\app.exe`}); err != nil {
		t.Fatal(err)
	}
	c.blockNow()
	if got := strings.Join(fw.Blocked(), "|"); got != `C:\Apps\app.exe` {
		t.Fatalf("missing targets wiped active block: got %q", got)
	}

	// (b) Targets file has a stale subset while firewall also blocks app.exe: both stay blocked.
	c.ksMu.Lock()
	err := c.saveTargetsLocked([]string{`C:\Apps\old.exe`})
	c.ksMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	c.blockNow()
	if got := strings.Join(fw.Blocked(), "|"); got != `C:\Apps\app.exe|C:\Apps\old.exe` {
		t.Fatalf("stale targets dropped active block: got %q", got)
	}

	// (c) Targets file is missing and firewall is currently empty: falls back to killTargets(cfg).
	if err := fw.Unblock(); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, "killswitch-targets.json"))
	c.blockNow()
	if got := strings.Join(fw.Blocked(), "|"); got != `C:\Apps\app.exe` {
		t.Fatalf("empty targets and empty firewall did not fall back to cfg: got %q", got)
	}
}

func TestSyncKillBlockFailureKeepsGuardAndReturnsError(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var blockErr error
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(l string) error {
		mu.Lock()
		err := blockErr
		mu.Unlock()
		if strings.Contains(l, "add rule") && err != nil {
			return err
		}
		return nil
	})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	sessDone := make(chan struct{})
	t.Cleanup(func() { close(sessDone) })
	sess := rt.NewFakeSession(func() {}, sessDone)

	var guardStarts, guardStops atomic.Int32
	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		hooks: hooks{
			firewall: fw,
			guard: func(string) (func(), error) {
				guardStarts.Add(1)
				return func() { guardStops.Add(1) }, nil
			},
		},
		sess: sess,
	}

	// Start while running: guard starts and block is absent.
	if err := c.syncKill(); err != nil {
		t.Fatalf("running syncKill: %v", err)
	}
	if guardStarts.Load() != 1 || guardStops.Load() != 0 {
		t.Fatalf("guard starts=%d stops=%d, want 1/0", guardStarts.Load(), guardStops.Load())
	}

	// Transition to stopping with failing fw.Block: must return error, keep guard, ksClean=false, ksErr set.
	mu.Lock()
	blockErr = errors.New("netsh add failed")
	mu.Unlock()
	c.mu.Lock()
	c.stopping = true
	c.mu.Unlock()

	err := c.syncKill()
	if err == nil || !strings.Contains(err.Error(), "netsh add failed") {
		t.Fatalf("syncKill err = %v, want netsh add failed", err)
	}
	if guardStops.Load() != 0 {
		t.Fatalf("guardStops = %d after Block failure, want 0", guardStops.Load())
	}
	c.mu.Lock()
	hasGuard := c.guardStop != nil
	ksErr := c.ksErr
	c.mu.Unlock()
	if !hasGuard {
		t.Fatal("c.guardStop was cleared after Block failure")
	}
	if c.ksClean {
		t.Fatal("c.ksClean became true after Block failure")
	}
	if !strings.Contains(ksErr, "netsh add failed") {
		t.Fatalf("ksErr = %q, want netsh add failed", ksErr)
	}
}

func TestStopFailsClosedWhenFirewallBlockFails(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var blockErr error
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(l string) error {
		mu.Lock()
		err := blockErr
		mu.Unlock()
		if strings.Contains(l, "add rule") && err != nil {
			return err
		}
		return nil
	})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	var guardStops atomic.Int32
	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		bridges:  vless.NewManager(),
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
		hooks: hooks{
			firewall: fw,
			guard: func(string) (func(), error) {
				return func() { guardStops.Add(1) }, nil
			},
		},
	}
	defer c.shutdown()

	sessDone := make(chan struct{})
	var stopCalls atomic.Int32
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() {
		stopCalls.Add(1)
		stopOnce.Do(func() { close(sessDone) })
	}, sessDone)
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		return sess, nil
	}
	if err := c.start(); err != nil {
		t.Fatalf("start: %v", err)
	}

	// Fail fw.Block during interactive stop: must refuse to stop capture and keep guard.
	mu.Lock()
	blockErr = errors.New("MpsSvc stopped")
	mu.Unlock()

	err := c.stop()
	if err == nil || !strings.Contains(err.Error(), "не удалось включить kill switch") || !strings.Contains(err.Error(), "MpsSvc stopped") {
		t.Fatalf("stop err = %v, want wrapped kill switch error", err)
	}
	if stopCalls.Load() != 0 || !sess.Running() {
		t.Fatalf("sess stopped on Block failure (stopCalls=%d running=%v)", stopCalls.Load(), sess.Running())
	}
	if guardStops.Load() != 0 {
		t.Fatalf("guardStops = %d on stop failure, want 0", guardStops.Load())
	}
	c.mu.Lock()
	stopping := c.stopping
	hasGuard := c.guardStop != nil
	ksErr := c.ksErr
	c.mu.Unlock()
	if stopping {
		t.Fatal("c.stopping remained true after failed stop")
	}
	if !hasGuard {
		t.Fatal("c.guardStop cleared on failed stop")
	}
	if !strings.Contains(ksErr, "MpsSvc stopped") {
		t.Fatalf("ksErr = %q, want MpsSvc stopped", ksErr)
	}

	// Recover firewall and retry stop: must block, stop guard, and stop session.
	mu.Lock()
	blockErr = nil
	mu.Unlock()

	if err := c.stop(); err != nil {
		t.Fatalf("retry stop err = %v, want nil", err)
	}
	if stopCalls.Load() != 1 || sess.Running() {
		t.Fatalf("retry stopCalls=%d running=%v, want 1/false", stopCalls.Load(), sess.Running())
	}
	if guardStops.Load() != 1 {
		t.Fatalf("guardStops = %d after retry stop, want 1", guardStops.Load())
	}
	c.mu.Lock()
	hasGuard = c.guardStop != nil
	ksErr = c.ksErr
	c.mu.Unlock()
	if hasGuard {
		t.Fatal("c.guardStop still set after successful stop")
	}
	if ksErr != "" {
		t.Fatalf("ksErr = %q after successful stop, want empty", ksErr)
	}
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("blocked = %v after successful stop, want [C:\\Apps\\app.exe]", got)
	}
}

func TestStopLockedDuringShutdownStopsSessionButKeepsGuardOnBlockFailure(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var blockErr error
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(l string) error {
		mu.Lock()
		err := blockErr
		mu.Unlock()
		if strings.Contains(l, "add rule") && err != nil {
			return err
		}
		return nil
	})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	var guardStops atomic.Int32
	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		bridges:  vless.NewManager(),
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
		hooks: hooks{
			firewall: fw,
			guard: func(string) (func(), error) {
				return func() { guardStops.Add(1) }, nil
			},
		},
	}
	defer c.shutdown()

	sessDone := make(chan struct{})
	var stopCalls atomic.Int32
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() {
		stopCalls.Add(1)
		stopOnce.Do(func() { close(sessDone) })
	}, sessDone)
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		return sess, nil
	}
	if err := c.start(); err != nil {
		t.Fatalf("start: %v", err)
	}

	mu.Lock()
	blockErr = errors.New("access denied")
	mu.Unlock()

	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()

	c.startMu.Lock()
	err := c.stopLocked()
	c.startMu.Unlock()
	if err != nil {
		t.Fatalf("shutdown stopLocked err = %v, want nil", err)
	}
	if stopCalls.Load() != 1 || sess.Running() {
		t.Fatalf("shutdown stopCalls=%d running=%v, want 1/false", stopCalls.Load(), sess.Running())
	}
	if guardStops.Load() != 0 {
		t.Fatalf("guardStops = %d during shutdown block failure, want 0", guardStops.Load())
	}
	c.mu.Lock()
	hasGuard := c.guardStop != nil
	stopping := c.stopping
	c.mu.Unlock()
	if !hasGuard {
		t.Fatal("c.guardStop was cleared during shutdown block failure")
	}
	if stopping {
		t.Fatal("c.stopping remained true after shutdown stopLocked")
	}
}

func TestStopWhenSessionAlreadyStoppedSurfacesSyncKillError(t *testing.T) {
	dir := t.TempDir()
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(l string) error {
		if strings.Contains(l, "add rule") {
			return errors.New("firewall unavailable")
		}
		return nil
	})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	sessDone := make(chan struct{})
	close(sessDone)
	sess := rt.NewFakeSession(func() {}, sessDone)

	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		hooks:    hooks{firewall: fw},
		sess:     sess,
	}

	if err := c.stop(); err == nil || !strings.Contains(err.Error(), "firewall unavailable") {
		t.Fatalf("stop err = %v, want firewall unavailable", err)
	}
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	if err := c.stop(); err != nil {
		t.Fatalf("closed stop err = %v, want nil", err)
	}
}

// A slow target scan in syncKill must not hold ksMu and block blockNow from
// installing firewall rules the instant capture fails; once the scan returns,
// syncKill must see the failed session and never call fw.Unblock().
func TestBlockNowDoesNotWaitForSlowSyncKill(t *testing.T) {
	dir := t.TempDir()
	var unblockCalls atomic.Int32
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(l string) error {
		if strings.Contains(l, "delete rule") && !strings.Contains(l, "program=") {
			unblockCalls.Add(1)
		}
		return nil
	})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	sessDone := make(chan struct{})
	t.Cleanup(func() { close(sessDone) })
	sess := rt.NewFakeSession(func() {}, sessDone)

	scanStarted := make(chan struct{})
	releaseScan := make(chan struct{})
	var scanOnce sync.Once

	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		sess:     sess,
		hooks: hooks{
			firewall: fw,
			guard:    func(string) (func(), error) { return func() {}, nil },
		},
		ksTargets: func(*config.Config) ([]string, []string) {
			scanOnce.Do(func() { close(scanStarted) })
			<-releaseScan
			return []string{`C:\Apps\app.exe`}, nil
		},
	}

	c.ksMu.Lock()
	if err := c.saveTargetsLocked([]string{`C:\Apps\app.exe`}); err != nil {
		c.ksMu.Unlock()
		t.Fatal(err)
	}
	c.ksMu.Unlock()

	syncDone := make(chan error, 1)
	go func() {
		syncDone <- c.syncKill()
	}()

	select {
	case <-scanStarted:
	case <-time.After(5 * time.Second):
		close(releaseScan)
		t.Fatal("syncKill did not enter target scan")
	}

	// Capture fails while syncKill is still scanning processes: blockNow must
	// acquire ksMu immediately without waiting for releaseScan.
	sess.Fail(errors.New("driver died"))
	blockDone := make(chan struct{})
	go func() {
		c.blockNow()
		close(blockDone)
	}()

	select {
	case <-blockDone:
	case <-time.After(2 * time.Second):
		close(releaseScan)
		t.Fatal("blockNow waited for slow syncKill target scan")
	}

	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		close(releaseScan)
		t.Fatalf("blocked immediately after blockNow = %v, want [C:\\Apps\\app.exe]", got)
	}

	close(releaseScan)
	select {
	case err := <-syncDone:
		if err != nil {
			t.Fatalf("syncKill err = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("syncKill did not finish after releaseScan")
	}

	if unblockCalls.Load() != 0 {
		t.Fatalf("unblockCalls = %d, want 0", unblockCalls.Load())
	}
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("blocked after syncKill = %v, want [C:\\Apps\\app.exe]", got)
	}
	c.ksMu.Lock()
	clean := c.ksClean
	c.ksMu.Unlock()
	if clean {
		t.Fatal("c.ksClean became true after failed session")
	}
}

// If capture fails, begins stopping, or begins closing after target scan and
// guard setup but right before fw.Unblock(), syncKill must re-check under c.mu,
// refuse to unblock, and keep/apply firewall rules fail-closed.
func TestSyncKillRechecksBeforeUnblock(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*controller, *rt.Session)
	}{
		{
			name: "session failed",
			mutate: func(_ *controller, sess *rt.Session) {
				sess.Fail(errors.New("driver died"))
			},
		},
		{
			name: "stopping",
			mutate: func(c *controller, _ *rt.Session) {
				c.mu.Lock()
				c.stopping = true
				c.mu.Unlock()
			},
		},
		{
			name: "closed",
			mutate: func(c *controller, _ *rt.Session) {
				c.mu.Lock()
				c.closed = true
				c.mu.Unlock()
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var unblockCalls atomic.Int32
			fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(l string) error {
				if strings.Contains(l, "delete rule") && !strings.Contains(l, "program=") {
					unblockCalls.Add(1)
				}
				return nil
			})
			if err := fw.Block([]string{`C:\Apps\app.exe`}); err != nil {
				t.Fatal(err)
			}

			cfg := config.Default()
			cfg.KillSwitch = true
			cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
			cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

			sessDone := make(chan struct{})
			t.Cleanup(func() { close(sessDone) })
			sess := rt.NewFakeSession(func() {}, sessDone)

			var guardStarts, guardStops, hookHits atomic.Int32
			c := &controller{
				path:     filepath.Join(dir, "config.json"),
				cfg:      cfg,
				checks:   map[string]probe.Report{},
				bridgeSt: map[string]vless.Status{},
				sess:     sess,
				hooks: hooks{
					firewall: fw,
					guard: func(string) (func(), error) {
						guardStarts.Add(1)
						return func() { guardStops.Add(1) }, nil
					},
				},
				ksTargets: func(*config.Config) ([]string, []string) {
					return []string{`C:\Apps\app.exe`}, nil
				},
			}
			c.ksBeforeUnblock = func() {
				hookHits.Add(1)
				tc.mutate(c, sess)
			}

			if err := c.syncKill(); err != nil {
				t.Fatalf("syncKill err = %v, want nil", err)
			}
			if hookHits.Load() != 1 {
				t.Fatalf("ksBeforeUnblock hits = %d, want 1", hookHits.Load())
			}
			if unblockCalls.Load() != 0 {
				t.Fatalf("unblockCalls = %d, want 0", unblockCalls.Load())
			}
			if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
				t.Fatalf("blocked = %v, want [C:\\Apps\\app.exe]", got)
			}
			c.ksMu.Lock()
			clean := c.ksClean
			c.ksMu.Unlock()
			if clean {
				t.Fatal("c.ksClean became true")
			}
			if guardStarts.Load() != 1 || guardStops.Load() != 1 {
				t.Fatalf("guard starts=%d stops=%d, want 1/1", guardStarts.Load(), guardStops.Load())
			}
		})
	}
}

func TestNoteKillTargetDebounceAndPreservedOnSyncAndStop(t *testing.T) {
	dir := t.TempDir()
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(string) error { return nil })
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	var saveCalls atomic.Int32
	oldSave := saveTargets
	saveTargets = func(state string, paths []string) error {
		saveCalls.Add(1)
		return oldSave(state, paths)
	}
	t.Cleanup(func() { saveTargets = oldSave })

	c := &controller{
		path:       filepath.Join(dir, "config.json"),
		cfg:        cfg,
		checks:     map[string]probe.Report{},
		bridgeSt:   map[string]vless.Status{},
		bridges:    vless.NewManager(),
		done:       make(chan struct{}),
		loopDone:   make(chan struct{}),
		ksDebounce: 30 * time.Millisecond,
		ksTargets: func(*config.Config) ([]string, []string) {
			return []string{`C:\Apps\app.exe`}, nil
		},
		hooks: hooks{
			firewall: fw,
			guard:    func(string) (func(), error) { return func() {}, nil },
		},
	}
	defer c.shutdown()

	sessDone := make(chan struct{})
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() {
		stopOnce.Do(func() { close(sessDone) })
	}, sessDone)
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		return sess, nil
	}
	if err := c.start(); err != nil {
		t.Fatalf("start: %v", err)
	}

	// Ignore empty and duplicate paths; batch a burst into one targets write.
	savesBeforeBurst := saveCalls.Load()
	c.noteKillTarget("")
	c.noteKillTarget("   ")
	c.noteKillTarget(`C:\Apps\child1.exe`)
	c.noteKillTarget(`c:\apps\child1.exe`)
	c.noteKillTarget(`\\?\C:\Apps\child2.exe`)
	c.noteKillTarget(`C:\Apps\companion.exe`)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if saveCalls.Load() > savesBeforeBurst {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Let any extra timer settle briefly to confirm batching wrote once.
	time.Sleep(60 * time.Millisecond)

	if gotCalls := saveCalls.Load() - savesBeforeBurst; gotCalls != 1 {
		t.Fatalf("debounced saveTargets calls = %d, want 1", gotCalls)
	}
	want := []string{
		`C:\Apps\app.exe`,
		`C:\Apps\child1.exe`,
		`C:\Apps\child2.exe`,
		`C:\Apps\companion.exe`,
	}
	if got := loadTargets(c.ksState()); !reflect.DeepEqual(got, want) {
		t.Fatalf("saved targets = %v, want %v", got, want)
	}

	// Repeating the same path does not trigger another flush.
	c.noteKillTarget(`C:\Apps\child1.exe`)
	time.Sleep(60 * time.Millisecond)
	if gotCalls := saveCalls.Load() - savesBeforeBurst; gotCalls != 1 {
		t.Fatalf("duplicate path caused extra saveTargets call: got %d, want 1", gotCalls)
	}

	// Subsequent syncKill() while capturing keeps all discovered targets.
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill: %v", err)
	}
	if got := loadTargets(c.ksState()); !reflect.DeepEqual(got, want) {
		t.Fatalf("targets after syncKill = %v, want %v", got, want)
	}

	// stop() blocks all discovered targets too (not just static rule targets).
	if err := c.stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if got := fw.Blocked(); !reflect.DeepEqual(got, want) {
		t.Fatalf("blocked after stop = %v, want %v", got, want)
	}

	// After stop, noteKillTarget is ignored.
	c.noteKillTarget(`C:\Apps\afterstop.exe`)
	time.Sleep(60 * time.Millisecond)
	c.mu.Lock()
	discoveredLen := len(c.ksDiscovered)
	c.mu.Unlock()
	if discoveredLen != 0 {
		t.Fatalf("ksDiscovered after stop = %d, want 0", discoveredLen)
	}
}

func TestKillTargetsExpandsPathGlobOnDisk(t *testing.T) {
	dir := t.TempDir()
	ver1 := filepath.Join(dir, "Discord", "app-1.0.9187")
	ver2 := filepath.Join(dir, "Discord", "app-1.0.9188")
	verDir := filepath.Join(dir, "Discord", "app-1.0.9189", "Discord.exe")
	for _, d := range []string{ver1, ver2, verDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	exe1 := filepath.Join(ver1, "Discord.exe")
	exe2 := filepath.Join(ver2, "Discord.exe")
	nonExe := filepath.Join(ver1, "Discord.txt")
	for _, f := range []string{exe1, exe2, nonExe} {
		if err := os.WriteFile(f, []byte("stub"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{
		{
			Process: filepath.Join(dir, "Discord", "app-*", "Discord.exe"),
			Action:  "proxy",
			Proxy:   "p",
		},
	}

	paths, missing := killTargets(cfg)
	if len(missing) != 0 {
		t.Fatalf("missing = %v, want empty", missing)
	}
	want := []string{exe1, exe2}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("paths = %v, want %v", paths, want)
	}
}

// WM_ENDSESSION installs the firewall rules from the targets already known,
// without the installed-apps scan: the registry and shortcuts walk can eat
// the whole budget before the rules reach Windows and the process is killed.
func TestShutdownWithinBlocksFastWithoutSlowTargetScan(t *testing.T) {
	dir := t.TempDir()
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(string) error { return nil })
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	sessDone := make(chan struct{})
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() { stopOnce.Do(func() { close(sessDone) }) }, sessDone)

	var scanCalls, guardStops atomic.Int32
	c := &controller{
		path:      filepath.Join(dir, "config.json"),
		cfg:       cfg,
		checks:    map[string]probe.Report{},
		bridgeSt:  map[string]vless.Status{},
		done:      make(chan struct{}),
		loopDone:  make(chan struct{}),
		sess:      sess,
		guardStop: func() { guardStops.Add(1) },
		ksTargets: func(*config.Config) ([]string, []string) {
			scanCalls.Add(1)
			return []string{`C:\Apps\app.exe`}, nil
		},
		hooks: hooks{firewall: fw},
	}
	c.ksMu.Lock()
	err := c.saveTargetsLocked([]string{`C:\Apps\child.exe`})
	c.ksMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	c.shutdownWithin(2500 * time.Millisecond)

	if calls := scanCalls.Load(); calls != 0 {
		t.Fatalf("ksTargets (installed-apps scan) ran %d times during session end", calls)
	}
	got := strings.Join(fw.Blocked(), "|")
	if !strings.Contains(got, `C:\Apps\child.exe`) || !strings.Contains(got, `C:\Apps\app.exe`) {
		t.Fatalf("blocked = %v, want the saved and config targets", fw.Blocked())
	}
	if guardStops.Load() != 1 {
		t.Fatalf("guardStops = %d after successful fast block, want 1", guardStops.Load())
	}
	if sess.Running() {
		t.Fatal("session still running after shutdownWithin")
	}
}

// If startMu is held past the session-end budget, shutdownWithin must still
// install the rules instead of returning with the firewall empty.
func TestShutdownWithinStillBlocksWhenStartMuContended(t *testing.T) {
	dir := t.TempDir()
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(string) error { return nil })
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		hooks:    hooks{firewall: fw},
	}
	c.ksMu.Lock()
	err := c.saveTargetsLocked([]string{`C:\Apps\child.exe`})
	c.ksMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	c.startMu.Lock()
	start := time.Now()
	c.shutdownWithin(50 * time.Millisecond)
	elapsed := time.Since(start)
	c.startMu.Unlock()

	if elapsed > 500*time.Millisecond {
		t.Fatalf("shutdownWithin took %v with startMu held, want about 50ms", elapsed)
	}
	got := strings.Join(fw.Blocked(), "|")
	if !strings.Contains(got, `C:\Apps\child.exe`) || !strings.Contains(got, `C:\Apps\app.exe`) {
		t.Fatalf("blocked = %v after contended shutdown, want the saved and config targets", fw.Blocked())
	}
}

// Rules persisted in killswitch.json must stay installed across a startup
// that does not capture, and be lifted only once capture is up.
func TestStartupKeepsPersistedRulesUntilCaptureStarts(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	state := killswitch.StatePath(configPath)
	if err := os.WriteFile(state, []byte(`["C:\\Apps\\app.exe"]`), 0o644); err != nil {
		t.Fatal(err)
	}
	var unblockCalls atomic.Int32
	fw := killswitch.NewWithRunner(state, func(line string) error {
		if strings.Contains(line, "delete rule") && !strings.Contains(line, "program=") {
			unblockCalls.Add(1)
		}
		return nil
	})
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("persisted rules not loaded: %v", got)
	}

	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	var guardStarts atomic.Int32
	c := &controller{
		path:     configPath,
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		bridges:  vless.NewManager(),
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
		hooks: hooks{
			firewall: fw,
			guard: func(string) (func(), error) {
				guardStarts.Add(1)
				return func() {}, nil
			},
		},
	}

	// Before capture starts, the persisted rules stay in place.
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill before start: %v", err)
	}
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("blocked before start = %v, want the persisted rule", got)
	}
	if unblockCalls.Load() != 0 {
		t.Fatalf("Unblock called %d times before capture started", unblockCalls.Load())
	}

	sessDone := make(chan struct{})
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() { stopOnce.Do(func() { close(sessDone) }) }, sessDone)
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		return sess, nil
	}
	if err := c.start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer c.shutdown()

	if got := fw.Blocked(); len(got) != 0 {
		t.Fatalf("blocked after capture started = %v, want none", got)
	}
	if unblockCalls.Load() == 0 {
		t.Fatal("rules were not lifted once capture started")
	}
	if guardStarts.Load() != 1 {
		t.Fatalf("guardStarts = %d, want 1", guardStarts.Load())
	}
}

// A kill switch that runs with Windows Firewall off cannot block anything:
// syncKill surfaces the problem in the window and warns once in the log,
// and clears both when the firewall comes back or the switch is turned off.
func TestKillSwitchFirewallWarning(t *testing.T) {
	dir := initTestLogging(t)
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(string) error { return nil })
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}
	st := killswitch.FirewallStatus{ServiceRunning: true, DisabledProfiles: []string{"Public"}}
	c := &controller{
		path: filepath.Join(dir, "config.json"),
		cfg:  cfg,
		hooks: hooks{
			firewall:       fw,
			firewallStatus: func() killswitch.FirewallStatus { return st },
		},
	}
	countWarns := func() int {
		n := 0
		for _, rec := range readLogRecords(t, dir) {
			if rec["event"] == logging.EventKillSwitchFirewallDisabled {
				n++
			}
		}
		return n
	}

	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill: %v", err)
	}
	if got := c.ksSnapshot(true).FirewallWarning; !strings.Contains(got, "Public") {
		t.Fatalf("FirewallWarning = %q, want a mention of Public", got)
	}
	if n := countWarns(); n != 1 {
		t.Fatalf("firewall warnings = %d, want 1", n)
	}

	// The same status on the next tick must not repeat the WARN.
	if err := c.syncKill(); err != nil {
		t.Fatalf("second syncKill: %v", err)
	}
	if n := countWarns(); n != 1 {
		t.Fatalf("firewall warnings after second sync = %d, want 1", n)
	}

	// The firewall comes back: the warning disappears.
	st = killswitch.FirewallStatus{ServiceRunning: true}
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill with active firewall: %v", err)
	}
	if got := c.ksSnapshot(true).FirewallWarning; got != "" {
		t.Fatalf("FirewallWarning = %q after the firewall came back", got)
	}

	// Turning the kill switch off clears a warning even while the firewall
	// is still disabled.
	st = killswitch.FirewallStatus{ServiceRunning: true, DisabledProfiles: []string{"Public"}}
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill with disabled firewall: %v", err)
	}
	if got := c.ksSnapshot(true).FirewallWarning; got == "" {
		t.Fatal("FirewallWarning empty while the firewall is disabled")
	}
	c.mu.Lock()
	c.cfg.KillSwitch = false
	c.mu.Unlock()
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill with kill switch off: %v", err)
	}
	if got := c.ksSnapshot(false).FirewallWarning; got != "" {
		t.Fatalf("FirewallWarning = %q after the kill switch was turned off", got)
	}
}

// When the firewall status check fails (e.g. access denied), the UI shows a
// neutral note instead of a yellow warning, and a single WARN record with stage
// and err_code is written to the structured log.
func TestKillSwitchFirewallAccessDeniedIsNeutralAndLogsStage(t *testing.T) {
	dir := initTestLogging(t)
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(string) error { return nil })
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}
	st := killswitch.FirewallStatus{
		Stage:   "open_service",
		ErrCode: 5,
		Err:     errors.New("Access is denied."),
	}
	c := &controller{
		path: filepath.Join(dir, "config.json"),
		cfg:  cfg,
		hooks: hooks{
			firewall:       fw,
			firewallStatus: func() killswitch.FirewallStatus { return st },
		},
	}

	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill: %v", err)
	}
	snap := c.ksSnapshot(true)
	if snap.FirewallWarning != "" {
		t.Fatalf("FirewallWarning = %q on access denied, want empty", snap.FirewallWarning)
	}
	if snap.FirewallNote != "Состояние брандмауэра проверить не удалось" {
		t.Fatalf("FirewallNote = %q, want neutral message", snap.FirewallNote)
	}

	findCheckWarns := func() []map[string]any {
		var out []map[string]any
		for _, rec := range readLogRecords(t, dir) {
			if rec["event"] == logging.EventSysWinAPIError && rec["operation"] == "killswitch.firewall_status" {
				out = append(out, rec)
			}
			if rec["event"] == logging.EventKillSwitchFirewallDisabled {
				t.Fatalf("unexpected %s record on check error: %+v", logging.EventKillSwitchFirewallDisabled, rec)
			}
		}
		return out
	}
	warns := findCheckWarns()
	if len(warns) != 1 {
		t.Fatalf("check error WARN records = %d, want 1", len(warns))
	}
	if warns[0]["level"] != "WARN" {
		t.Fatalf("level = %v, want WARN", warns[0]["level"])
	}
	if warns[0]["stage"] != "open_service" {
		t.Fatalf("stage = %v, want open_service", warns[0]["stage"])
	}
	if warns[0]["err_code"] != "win32:5" {
		t.Fatalf("err_code = %v, want win32:5", warns[0]["err_code"])
	}

	// Second tick with the same error must not spam the log.
	if err := c.syncKill(); err != nil {
		t.Fatalf("second syncKill: %v", err)
	}
	if n := len(findCheckWarns()); n != 1 {
		t.Fatalf("check error WARN records after second sync = %d, want 1", n)
	}

	// Firewall check recovers: neutral note disappears.
	st = killswitch.FirewallStatus{ServiceRunning: true}
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill after recovery: %v", err)
	}
	if snap := c.ksSnapshot(true); snap.FirewallNote != "" || snap.FirewallWarning != "" {
		t.Fatalf("after recovery: note=%q warning=%q, want both empty", snap.FirewallNote, snap.FirewallWarning)
	}
}

// The window drives the kill switch through the HTTP API. A firewall block
// that fails must refuse to stop capture, keep the guard alive, and surface
// the problem in /api/state; a Windows Firewall that cannot enforce the
// switch must be visible there too. All of it runs through injected hooks:
// no netsh command and no Windows Firewall profile is touched.
func TestAPIStopFailClosedAndStateFirewallWarning(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var blockErr error
	fw := killswitch.NewWithRunner(filepath.Join(dir, "killswitch.json"), func(line string) error {
		mu.Lock()
		err := blockErr
		mu.Unlock()
		if strings.Contains(line, "add rule") && err != nil {
			return err
		}
		return nil
	})

	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	var statusMu sync.Mutex
	status := killswitch.FirewallStatus{ServiceRunning: true}
	statusNow := func() killswitch.FirewallStatus {
		statusMu.Lock()
		defer statusMu.Unlock()
		return status
	}
	var guardStops atomic.Int32
	c := newController(filepath.Join(dir, "config.json"), cfg, nil, hooks{
		guard: func(string) (func(), error) {
			return func() { guardStops.Add(1) }, nil
		},
	})
	defer c.shutdown()
	// The firewall is injected after newController so its 15-second sync loop
	// does not run: the test drives syncKill through the API itself.
	c.hooks.firewall = fw
	c.hooks.firewallStatus = statusNow
	c.ksTargets = func(*config.Config) ([]string, []string) {
		return []string{`C:\Apps\app.exe`}, nil
	}

	sessDone := make(chan struct{})
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() { stopOnce.Do(func() { close(sessDone) }) }, sessDone)
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		return sess, nil
	}

	const host = "127.0.0.1:5000"
	h := c.Handler()
	do := func(method, path, body string) (int, []byte) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = host
		req.Header.Set(tokenHeader, c.token)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code, rr.Body.Bytes()
	}
	type apiState struct {
		Running    bool `json:"running"`
		KillSwitch struct {
			On              bool     `json:"on"`
			Blocked         []string `json:"blocked"`
			Error           string   `json:"error"`
			FirewallWarning string   `json:"firewallWarning"`
			FirewallNote    string   `json:"firewallNote"`
		} `json:"killSwitch"`
	}
	getState := func() apiState {
		t.Helper()
		code, body := do(http.MethodGet, "/api/state", "")
		if code != http.StatusOK {
			t.Fatalf("GET /api/state = %d: %s", code, body)
		}
		var st apiState
		if err := json.Unmarshal(body, &st); err != nil {
			t.Fatalf("state json: %v: %s", err, body)
		}
		return st
	}

	// A disabled profile and a stopped MpsSvc both make the switch unable to
	// block anything; /api/state must say so.
	for _, tc := range []struct {
		name string
		st   killswitch.FirewallStatus
		want string
	}{
		{"disabled profile", killswitch.FirewallStatus{ServiceRunning: true, DisabledProfiles: []string{"Public"}}, "Public"},
		{"service stopped", killswitch.FirewallStatus{ServiceRunning: false}, "MpsSvc"},
	} {
		statusMu.Lock()
		status = tc.st
		statusMu.Unlock()
		if err := c.syncKill(); err != nil {
			t.Fatalf("%s: syncKill: %v", tc.name, err)
		}
		st := getState()
		if !st.KillSwitch.On {
			t.Fatalf("%s: killSwitch.on = false, want true", tc.name)
		}
		if !strings.Contains(st.KillSwitch.FirewallWarning, tc.want) {
			t.Fatalf("%s: killSwitch.firewallWarning = %q, want a mention of %s", tc.name, st.KillSwitch.FirewallWarning, tc.want)
		}
	}
	// An access-denied check error must surface only as a neutral note, never
	// as a yellow firewall warning.
	statusMu.Lock()
	status = killswitch.FirewallStatus{Stage: "open_service", ErrCode: 5, Err: errors.New("Access is denied.")}
	statusMu.Unlock()
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill with access denied: %v", err)
	}
	if st := getState(); st.KillSwitch.FirewallWarning != "" || st.KillSwitch.FirewallNote != "Состояние брандмауэра проверить не удалось" {
		t.Fatalf("access denied state: warning=%q note=%q", st.KillSwitch.FirewallWarning, st.KillSwitch.FirewallNote)
	}

	statusMu.Lock()
	status = killswitch.FirewallStatus{ServiceRunning: true}
	statusMu.Unlock()
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill with the firewall back: %v", err)
	}
	if st := getState(); st.KillSwitch.FirewallWarning != "" || st.KillSwitch.FirewallNote != "" {
		t.Fatalf("killSwitch warning=%q note=%q after the firewall came back", st.KillSwitch.FirewallWarning, st.KillSwitch.FirewallNote)
	}

	// Start capture: the guard is up and the rules are lifted.
	if code, body := do(http.MethodPost, "/api/start", "{}"); code != http.StatusOK {
		t.Fatalf("POST /api/start = %d: %s", code, body)
	}
	if st := getState(); !st.Running {
		t.Fatal("capture is not running after /api/start")
	}

	// netsh fails: Stop must refuse to end capture and keep the guard.
	mu.Lock()
	blockErr = errors.New("netsh: access denied")
	mu.Unlock()
	code, body := do(http.MethodPost, "/api/stop", "{}")
	if code < 400 || code >= 600 {
		t.Fatalf("POST /api/stop with a failing firewall = %d, want 4xx/5xx: %s", code, body)
	}
	var apiErr struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &apiErr); err != nil || apiErr.Error == "" {
		t.Fatalf("POST /api/stop error body = %s", body)
	}
	for _, want := range []string{"kill switch", "остаётся активным", "access denied"} {
		if !strings.Contains(apiErr.Error, want) {
			t.Fatalf("POST /api/stop error = %q, want a mention of %q", apiErr.Error, want)
		}
	}
	st := getState()
	if !st.Running {
		t.Fatal("capture stopped although the kill switch block failed")
	}
	if !strings.Contains(st.KillSwitch.Error, "access denied") {
		t.Fatalf("killSwitch.error = %q, want access denied", st.KillSwitch.Error)
	}
	if n := guardStops.Load(); n != 0 {
		t.Fatalf("guard stopped %d times after a failed block, want 0", n)
	}

	// netsh recovers: Stop succeeds, the guard stops, and the target stays
	// blocked.
	mu.Lock()
	blockErr = nil
	mu.Unlock()
	if code, body := do(http.MethodPost, "/api/stop", "{}"); code != http.StatusOK {
		t.Fatalf("POST /api/stop after recovery = %d: %s", code, body)
	}
	st = getState()
	if st.Running {
		t.Fatal("capture still running after a successful /api/stop")
	}
	if got := strings.Join(st.KillSwitch.Blocked, "|"); got != `C:\Apps\app.exe` {
		t.Fatalf("killSwitch.blocked = %q, want [%s]", got, `C:\Apps\app.exe`)
	}
	if st.KillSwitch.Error != "" {
		t.Fatalf("killSwitch.error = %q after a successful stop", st.KillSwitch.Error)
	}
	if n := guardStops.Load(); n != 1 {
		t.Fatalf("guard stopped %d times after a successful stop, want 1", n)
	}
}
