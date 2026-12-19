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

// fakeKSBackend is a thread-safe in-memory killswitch.Backend for unit tests.
// No test in package gui ever touches real WFP or Windows Firewall.
type fakeKSBackend struct {
	mu           sync.Mutex
	syncErr      error
	clearErr     error
	cleanupErr   error
	legacyErr    error
	onClear      func()
	syncCalls    int
	clearCalls   int
	cleanupCalls int
	legacyCalls  int
}

func (b *fakeKSBackend) Sync(paths []string) ([]string, error) {
	b.mu.Lock()
	b.syncCalls++
	err := b.syncErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return append([]string(nil), paths...), nil
}

func (b *fakeKSBackend) Clear() error {
	b.mu.Lock()
	b.clearCalls++
	err := b.clearErr
	fn := b.onClear
	b.mu.Unlock()
	if fn != nil {
		fn()
	}
	return err
}

func (b *fakeKSBackend) Cleanup() error {
	b.mu.Lock()
	b.cleanupCalls++
	err := b.cleanupErr
	b.mu.Unlock()
	return err
}

func (b *fakeKSBackend) CleanLegacy() error {
	b.mu.Lock()
	b.legacyCalls++
	err := b.legacyErr
	b.mu.Unlock()
	return err
}

func (b *fakeKSBackend) clears() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.clearCalls
}

func (b *fakeKSBackend) setSyncErr(err error) {
	b.mu.Lock()
	b.syncErr = err
	b.mu.Unlock()
}

func (b *fakeKSBackend) setClearErr(err error) {
	b.mu.Lock()
	b.clearErr = err
	b.mu.Unlock()
}

// When capture fails, the targets saved for the guard are blocked at once,
// before the session's teardown and a new search for the programs.
func TestBlockNowUsesSavedTargets(t *testing.T) {
	dir := t.TempDir()
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}
	c := newController(filepath.Join(dir, "config.json"), cfg, nil, hooks{firewall: fw})
	defer c.shutdown()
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
	// ksNeedsPoll may still be reading the previous config after releasing mu.
	next := cloneCfg(c.cfg)
	next.KillSwitch = true
	c.cfg = next
	c.mu.Unlock()
	c.blockNow()
	if got := strings.Join(fw.Blocked(), "|"); got != `C:\Apps\app.exe|C:\Apps\child.exe` {
		t.Fatalf("blocked %s", got)
	}
}

func TestSyncKillUnblocksOrphanedRulesAndRetriesErrors(t *testing.T) {
	dir := t.TempDir()
	b := &fakeKSBackend{}
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)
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

	// First syncKill fails Clear: must return error, record ksErr and NOT mark ksClean.
	b.setClearErr(errors.New("wfp: access denied"))
	if err := c.syncKill(); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("first syncKill err = %v, want access denied", err)
	}
	if b.clears() != 1 {
		t.Fatalf("clearCalls = %d, want 1", b.clears())
	}
	if c.ksErr == "" || c.ksClean {
		t.Fatalf("ksErr=%q ksClean=%v after failed unblock", c.ksErr, c.ksClean)
	}

	// Second syncKill retries Unblock even with empty killswitch.json.
	b.setClearErr(nil)
	if err := c.syncKill(); err != nil {
		t.Fatalf("second syncKill err = %v, want nil", err)
	}
	if b.clears() != 2 {
		t.Fatalf("clearCalls = %d, want 2 (retry after error)", b.clears())
	}
	if c.ksErr != "" || !c.ksClean {
		t.Fatalf("ksErr=%q ksClean=%v after successful unblock", c.ksErr, c.ksClean)
	}

	// Subsequent syncKill while still clean does not spam backend.
	c.syncKill()
	if b.clears() != 2 {
		t.Fatalf("clearCalls = %d, want 2 while already clean", b.clears())
	}
}

func TestSyncKillDoesNotUnblockOnGuardOrSaveFailure(t *testing.T) {
	dir := t.TempDir()
	b := &fakeKSBackend{}
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)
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
	if b.clears() != 0 {
		t.Fatalf("unblockCalls = %d after guard failure, want 0", b.clears())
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
	if b.clears() != 0 {
		t.Fatalf("unblockCalls = %d after saveTargets failure, want 0", b.clears())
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
	if b.clears() != 1 {
		t.Fatalf("unblockCalls = %d with ErrUnsupported guard, want 1", b.clears())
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
	b := &fakeKSBackend{}
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)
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
	if b.clears() == 0 {
		t.Fatal("running session did not unblock")
	}

	// Once closed, the same running session must block, not unblock.
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	beforeClears := b.clears()
	c.syncKill()
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("closed controller blocked = %v, want [C:\\Apps\\app.exe]", got)
	}
	if b.clears() != beforeClears {
		t.Fatalf("closed controller called Unblock %d times, want 0", b.clears()-beforeClears)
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
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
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
	b := &fakeKSBackend{}
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)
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
	b.setSyncErr(errors.New("wfp sync failed"))
	c.mu.Lock()
	c.stopping = true
	c.mu.Unlock()

	err := c.syncKill()
	if err == nil || !strings.Contains(err.Error(), "wfp sync failed") {
		t.Fatalf("syncKill err = %v, want wfp sync failed", err)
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
	if !strings.Contains(ksErr, "wfp sync failed") {
		t.Fatalf("ksErr = %q, want wfp sync failed", ksErr)
	}
}

func TestStopFailsClosedWhenFirewallBlockFails(t *testing.T) {
	dir := t.TempDir()
	b := &fakeKSBackend{}
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)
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
	b.setSyncErr(errors.New("BFE stopped"))

	err := c.stop()
	if err == nil || !strings.Contains(err.Error(), "не удалось включить kill switch") || !strings.Contains(err.Error(), "BFE stopped") {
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
	if !strings.Contains(ksErr, "BFE stopped") {
		t.Fatalf("ksErr = %q, want BFE stopped", ksErr)
	}

	// Recover backend and retry stop: must block, stop guard, and stop session.
	b.setSyncErr(nil)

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
	b := &fakeKSBackend{}
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)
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

	b.setSyncErr(errors.New("access denied"))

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
	b := &fakeKSBackend{syncErr: errors.New("firewall unavailable")}
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)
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
	b := &fakeKSBackend{}
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)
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

	if b.clears() != 0 {
		t.Fatalf("unblockCalls = %d, want 0", b.clears())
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
			b := &fakeKSBackend{}
			fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)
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
			if b.clears() != 0 {
				t.Fatalf("unblockCalls = %d, want 0", b.clears())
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
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	var saveCalls atomic.Int32
	oldSave := saveTargets
	saveTargets = func(state string, paths []string) error {
		err := oldSave(state, paths)
		saveCalls.Add(1)
		return err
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
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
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
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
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
	b := &fakeKSBackend{}
	fw := killswitch.NewWithBackend(state, b)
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
	if b.clears() != 0 {
		t.Fatalf("Unblock called %d times before capture started", b.clears())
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
	if b.clears() == 0 {
		t.Fatal("rules were not lifted once capture started")
	}
	if guardStarts.Load() != 1 {
		t.Fatalf("guardStarts = %d, want 1", guardStarts.Load())
	}
}

// A kill switch that runs with BFE stopped cannot enforce WFP filters:
// syncKill surfaces the problem in the window and warns once in the log,
// and clears both when BFE comes back or the switch is turned off.
// Disabled Windows Firewall (MpsSvc / profiles) while BFE runs is only a
// neutral grey informational note, never a warning.
func TestKillSwitchFirewallWarning(t *testing.T) {
	dir := initTestLogging(t)
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}
	st := killswitch.FirewallStatus{BFERunning: false}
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
	if got := c.ksSnapshot(true).FirewallWarning; !strings.Contains(got, "BFE") {
		t.Fatalf("FirewallWarning = %q, want a mention of BFE", got)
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

	// BFE is running while Windows Firewall Public profile is disabled:
	// warning clears, grey informational note appears, NO extra WARN logged.
	st = killswitch.FirewallStatus{BFERunning: true, ServiceRunning: true, DisabledProfiles: []string{"Public"}}
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill with BFE active and disabled profile: %v", err)
	}
	snap := c.ksSnapshot(true)
	if snap.FirewallWarning != "" {
		t.Fatalf("FirewallWarning = %q while BFE is active, want empty", snap.FirewallWarning)
	}
	if !strings.Contains(snap.FirewallNote, "Public") || !strings.Contains(snap.FirewallNote, "WFP") {
		t.Fatalf("FirewallNote = %q, want grey info note mentioning Public and WFP", snap.FirewallNote)
	}
	if n := countWarns(); n != 1 {
		t.Fatalf("firewall warnings increased to %d for disabled profile while BFE active", n)
	}

	// Both BFE and Windows Firewall enabled: both warning and note clear.
	st = killswitch.FirewallStatus{BFERunning: true, ServiceRunning: true}
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill with BFE and firewall active: %v", err)
	}
	if snap := c.ksSnapshot(true); snap.FirewallWarning != "" || snap.FirewallNote != "" {
		t.Fatalf("warning=%q note=%q after recovery, want empty", snap.FirewallWarning, snap.FirewallNote)
	}

	// Turning the kill switch off clears a BFE warning even while BFE is stopped.
	st = killswitch.FirewallStatus{BFERunning: false}
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill with BFE stopped: %v", err)
	}
	if got := c.ksSnapshot(true).FirewallWarning; got == "" {
		t.Fatal("FirewallWarning empty while BFE is stopped")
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

// When the BFE status check fails (e.g. access denied), the UI shows a
// neutral note instead of a yellow warning, and a single WARN record with stage
// and err_code is written to the structured log.
func TestKillSwitchFirewallAccessDeniedIsNeutralAndLogsStage(t *testing.T) {
	dir := initTestLogging(t)
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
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
	if !strings.Contains(snap.FirewallNote, "BFE") {
		t.Fatalf("FirewallNote = %q, want neutral BFE message", snap.FirewallNote)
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

	// BFE check recovers: neutral note disappears.
	st = killswitch.FirewallStatus{BFERunning: true, ServiceRunning: true}
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill after recovery: %v", err)
	}
	if snap := c.ksSnapshot(true); snap.FirewallNote != "" || snap.FirewallWarning != "" {
		t.Fatalf("after recovery: note=%q warning=%q, want both empty", snap.FirewallNote, snap.FirewallWarning)
	}
}

// The window drives the kill switch through the HTTP API. A WFP block
// that fails must refuse to stop capture, keep the guard alive, and surface
// the problem in /api/state; a stopped BFE service must be visible as a warning
// while a disabled Windows Firewall profile is only a neutral grey note. All
// of it runs through injected hooks: no real WFP or Windows Firewall is touched.
func TestAPIStopFailClosedAndStateFirewallWarning(t *testing.T) {
	dir := t.TempDir()
	b := &fakeKSBackend{}
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)

	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	var statusMu sync.Mutex
	status := killswitch.FirewallStatus{BFERunning: true, ServiceRunning: true}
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

	// A stopped BFE service means WFP cannot enforce rules: must surface as a warning.
	statusMu.Lock()
	status = killswitch.FirewallStatus{BFERunning: false}
	statusMu.Unlock()
	if err := c.syncKill(); err != nil {
		t.Fatalf("BFE stopped: syncKill: %v", err)
	}
	if st := getState(); !st.KillSwitch.On || !strings.Contains(st.KillSwitch.FirewallWarning, "BFE") {
		t.Fatalf("BFE stopped state: on=%v warning=%q", st.KillSwitch.On, st.KillSwitch.FirewallWarning)
	}

	// Disabled Windows Firewall profile while BFE is running: neutral grey note only.
	statusMu.Lock()
	status = killswitch.FirewallStatus{BFERunning: true, ServiceRunning: true, DisabledProfiles: []string{"Public"}}
	statusMu.Unlock()
	if err := c.syncKill(); err != nil {
		t.Fatalf("disabled profile: syncKill: %v", err)
	}
	if st := getState(); st.KillSwitch.FirewallWarning != "" || !strings.Contains(st.KillSwitch.FirewallNote, "Public") {
		t.Fatalf("disabled profile state: warning=%q note=%q", st.KillSwitch.FirewallWarning, st.KillSwitch.FirewallNote)
	}

	// An access-denied check error must surface only as a neutral note, never
	// as a yellow warning.
	statusMu.Lock()
	status = killswitch.FirewallStatus{Stage: "open_service", ErrCode: 5, Err: errors.New("Access is denied.")}
	statusMu.Unlock()
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill with access denied: %v", err)
	}
	if st := getState(); st.KillSwitch.FirewallWarning != "" || !strings.Contains(st.KillSwitch.FirewallNote, "BFE") {
		t.Fatalf("access denied state: warning=%q note=%q", st.KillSwitch.FirewallWarning, st.KillSwitch.FirewallNote)
	}

	statusMu.Lock()
	status = killswitch.FirewallStatus{BFERunning: true, ServiceRunning: true}
	statusMu.Unlock()
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill with BFE back: %v", err)
	}
	if st := getState(); st.KillSwitch.FirewallWarning != "" || st.KillSwitch.FirewallNote != "" {
		t.Fatalf("killSwitch warning=%q note=%q after recovery", st.KillSwitch.FirewallWarning, st.KillSwitch.FirewallNote)
	}

	// Start capture: the guard is up and the rules are lifted.
	if code, body := do(http.MethodPost, "/api/start", "{}"); code != http.StatusOK {
		t.Fatalf("POST /api/start = %d: %s", code, body)
	}
	if st := getState(); !st.Running {
		t.Fatal("capture is not running after /api/start")
	}

	// Backend fails: Stop must refuse to end capture and keep the guard.
	b.setSyncErr(errors.New("wfp: access denied"))
	code, body := do(http.MethodPost, "/api/stop", "{}")
	if code < 400 || code >= 600 {
		t.Fatalf("POST /api/stop with a failing backend = %d, want 4xx/5xx: %s", code, body)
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

	// Backend recovers: Stop succeeds, the guard stops, and the target stays blocked.
	b.setSyncErr(nil)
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

// If the guard process is killed while capture is running, the main process
// must notice immediately, log WARN killswitch.guard.died, and restart the
// guard. A clean stop must never trigger killswitch.guard.died or a restart.
func TestGuardWatchdogLogsAndRestartsOnUnexpectedDeath(t *testing.T) {
	dir := initTestLogging(t)
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	type guardProc struct {
		pid     int
		stopped atomic.Bool
		onExit  func(int, error)
	}
	var procMu sync.Mutex
	var procs []*guardProc
	nextPID := 5000

	sessDone := make(chan struct{})
	t.Cleanup(func() { close(sessDone) })
	sess := rt.NewFakeSession(func() {}, sessDone)

	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		sess:     sess,
		ksTargets: func(*config.Config) ([]string, []string) {
			return []string{`C:\Apps\app.exe`}, nil
		},
		hooks: hooks{
			firewall: fw,
			guardWatch: func(_ string, onExit func(int, error)) (func(), error) {
				procMu.Lock()
				nextPID++
				p := &guardProc{pid: nextPID, onExit: onExit}
				procs = append(procs, p)
				procMu.Unlock()
				return func() { p.stopped.Store(true) }, nil
			},
		},
	}

	if err := c.syncKill(); err != nil {
		t.Fatalf("initial syncKill: %v", err)
	}
	procMu.Lock()
	if len(procs) != 1 {
		procMu.Unlock()
		t.Fatalf("started guards = %d, want 1", len(procs))
	}
	first := procs[0]
	procMu.Unlock()

	// Simulate external kill of guard #1 while capture is running.
	first.onExit(first.pid, errors.New("exit status 1"))

	procMu.Lock()
	gotProcs := len(procs)
	second := procs[len(procs)-1]
	procMu.Unlock()
	if gotProcs != 2 {
		t.Fatalf("started guards after first kill = %d, want 2 (immediate restart)", gotProcs)
	}

	var diedRecs []map[string]any
	for _, rec := range readLogRecords(t, dir) {
		if rec["event"] == logging.EventKillSwitchGuardDied {
			diedRecs = append(diedRecs, rec)
		}
	}
	if len(diedRecs) != 1 {
		t.Fatalf("killswitch.guard.died records = %d, want 1", len(diedRecs))
	}
	if diedRecs[0]["level"] != "WARN" {
		t.Errorf("level = %v, want WARN", diedRecs[0]["level"])
	}
	if pid, _ := diedRecs[0]["guard_pid"].(float64); int(pid) != first.pid {
		t.Errorf("guard_pid = %v, want %d", diedRecs[0]["guard_pid"], first.pid)
	}
	if attempt, _ := diedRecs[0]["attempt"].(float64); attempt != 1 {
		t.Errorf("attempt = %v, want 1", diedRecs[0]["attempt"])
	}
	if delay, _ := diedRecs[0]["restart_in_ms"].(float64); delay != 0 {
		t.Errorf("restart_in_ms = %v, want 0 for first death", diedRecs[0]["restart_in_ms"])
	}

	// Clean stop must NOT trigger killswitch.guard.died or a third guard.
	c.ksMu.Lock()
	c.stopGuardLocked()
	c.ksMu.Unlock()
	if !second.stopped.Load() {
		t.Fatal("second guard was not cleanly stopped")
	}
	// Even a late callback after stopGuardLocked must be ignored.
	second.onExit(second.pid, errors.New("late exit"))
	procMu.Lock()
	gotProcs = len(procs)
	procMu.Unlock()
	if gotProcs != 2 {
		t.Fatalf("started guards after clean stop = %d, want 2", gotProcs)
	}
}

// Repeated rapid guard kills must be rate-limited (exponential backoff +
// rolling-window cap) so a broken environment never causes an infinite tight
// restart loop.
func TestGuardWatchdogRateLimitsRepeatedDeaths(t *testing.T) {
	dir := initTestLogging(t)
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	type guardProc struct {
		pid    int
		onExit func(int, error)
	}
	var procMu sync.Mutex
	var procs []*guardProc
	startedCh := make(chan *guardProc, 16)
	nextPID := 6000

	sessDone := make(chan struct{})
	t.Cleanup(func() { close(sessDone) })
	sess := rt.NewFakeSession(func() {}, sessDone)

	c := &controller{
		path:              filepath.Join(dir, "config.json"),
		cfg:               cfg,
		checks:            map[string]probe.Report{},
		bridgeSt:          map[string]vless.Status{},
		sess:              sess,
		guardBackoffBase:  25 * time.Millisecond,
		guardBackoffMax:   100 * time.Millisecond,
		guardStableAfter:  5 * time.Second,
		guardRateWindow:   2 * time.Second,
		guardMaxPerWindow: 3,
		ksTargets: func(*config.Config) ([]string, []string) {
			return []string{`C:\Apps\app.exe`}, nil
		},
		hooks: hooks{
			firewall: fw,
			guardWatch: func(_ string, onExit func(int, error)) (func(), error) {
				procMu.Lock()
				nextPID++
				p := &guardProc{pid: nextPID, onExit: onExit}
				procs = append(procs, p)
				procMu.Unlock()
				startedCh <- p
				return func() {}, nil
			},
		},
	}
	t.Cleanup(func() {
		c.ksMu.Lock()
		c.stopGuardLocked()
		c.ksMu.Unlock()
	})

	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill: %v", err)
	}
	waitNext := func(timeout time.Duration) *guardProc {
		t.Helper()
		select {
		case p := <-startedCh:
			return p
		case <-time.After(timeout):
			t.Fatal("timed out waiting for guard restart")
			return nil
		}
	}

	g1 := waitNext(time.Second)
	// 1st death: immediate restart (delay=0).
	g1.onExit(g1.pid, errors.New("killed 1"))
	g2 := waitNext(time.Second)

	// 2nd death: delayed by base (25ms). Calling syncKill() immediately must
	// respect the cooldown and NOT bypass rate limiting.
	g2.onExit(g2.pid, errors.New("killed 2"))
	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill during backoff: %v", err)
	}
	procMu.Lock()
	if len(procs) != 2 {
		procMu.Unlock()
		t.Fatalf("syncKill bypassed guard backoff: started=%d, want 2", len(procs))
	}
	procMu.Unlock()
	g3 := waitNext(time.Second)

	// 3rd death: delayed by 2*base (50ms).
	g3.onExit(g3.pid, errors.New("killed 3"))
	g4 := waitNext(time.Second)

	// 4th death exceeds guardMaxPerWindow (3 in 2s): rate_limited=true, wait ~2s.
	g4.onExit(g4.pid, errors.New("killed 4"))
	select {
	case p := <-startedCh:
		t.Fatalf("guard restarted too soon while rate-limited (pid=%d)", p.pid)
	case <-time.After(150 * time.Millisecond):
		// Expected: rate-limited!
	}

	var rateLimitedSeen bool
	var diedCount int
	for _, rec := range readLogRecords(t, dir) {
		if rec["event"] == logging.EventKillSwitchGuardDied {
			diedCount++
			if rl, _ := rec["rate_limited"].(bool); rl {
				rateLimitedSeen = true
			}
		}
	}
	if diedCount != 4 {
		t.Fatalf("killswitch.guard.died count = %d, want 4", diedCount)
	}
	if !rateLimitedSeen {
		t.Fatal("expected rate_limited=true record after exceeding guardMaxPerWindow")
	}
}

type fakePrearmKSBackend struct {
	fakeKSBackend
	armCalls    [][]string
	disarmCalls int
	armErr      error
	disarmErr   error
	dynActive   bool
	ops         []string
	onArm       func([]string)
}

var _ killswitch.PrearmBackend = (*fakePrearmKSBackend)(nil)

func (b *fakePrearmKSBackend) Sync(paths []string) ([]string, error) {
	b.mu.Lock()
	b.ops = append(b.ops, "sync")
	b.mu.Unlock()
	applied, err := b.fakeKSBackend.Sync(paths)
	if err == nil {
		b.mu.Lock()
		b.dynActive = false
		b.mu.Unlock()
	}
	return applied, err
}

func (b *fakePrearmKSBackend) Clear() error {
	b.mu.Lock()
	b.ops = append(b.ops, "clear")
	b.dynActive = false
	b.mu.Unlock()
	return b.fakeKSBackend.Clear()
}

func (b *fakePrearmKSBackend) Arm(paths []string, beforeLift func() error) ([]string, error) {
	b.mu.Lock()
	b.ops = append(b.ops, "arm")
	cp := append([]string(nil), paths...)
	b.armCalls = append(b.armCalls, cp)
	onArm := b.onArm
	armErr := b.armErr
	b.mu.Unlock()

	if onArm != nil {
		onArm(cp)
	}
	if beforeLift != nil {
		if err := beforeLift(); err != nil {
			b.mu.Lock()
			b.dynActive = false
			b.mu.Unlock()
			return nil, err
		}
	}
	if armErr != nil {
		return nil, armErr
	}
	b.mu.Lock()
	b.dynActive = len(cp) > 0
	b.mu.Unlock()
	return cp, nil
}

func (b *fakePrearmKSBackend) Disarm() error {
	b.mu.Lock()
	b.ops = append(b.ops, "disarm")
	b.disarmCalls++
	b.dynActive = false
	err := b.disarmErr
	b.mu.Unlock()
	return err
}

func (b *fakePrearmKSBackend) HasDynamicPermits() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dynActive
}

func (b *fakePrearmKSBackend) snapshotOps() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.ops...)
}

func newPrearmTestController(t *testing.T, b killswitch.Backend) (*controller, *killswitch.Firewall, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	dir := t.TempDir()
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p", KillSwitch: func() *bool { v := true; return &v }()}}

	var guardStarts, guardStops atomic.Int32
	c := &controller{
		path:       filepath.Join(dir, "config.json"),
		cfg:        cfg,
		checks:     map[string]probe.Report{},
		bridgeSt:   map[string]vless.Status{},
		bridges:    vless.NewManager(),
		done:       make(chan struct{}),
		loopDone:   make(chan struct{}),
		ksDebounce: 25 * time.Millisecond,
		ksTargets: func(*config.Config) ([]string, []string) {
			return []string{`C:\Apps\app.exe`}, nil
		},
		hooks: hooks{
			firewall: fw,
			guard: func(string) (func(), error) {
				guardStarts.Add(1)
				return func() { guardStops.Add(1) }, nil
			},
		},
	}
	return c, fw, &guardStarts, &guardStops
}

func TestPrearmStopFailureKeepsCaptureOrDisarmsBeforeShutdown(t *testing.T) {
	b := &fakePrearmKSBackend{}
	c, fw, _, guardStops := newPrearmTestController(t, b)
	defer c.shutdown()
	done := make(chan struct{})
	var once sync.Once
	sess := rt.NewFakeSession(func() {
		once.Do(func() {
			if b.HasDynamicPermits() || fw.Armed() {
				t.Error("capture stopped before removing dynamic permits")
			}
			close(done)
		})
	}, done)
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		return sess, nil
	}
	if err := c.start(); err != nil {
		t.Fatal(err)
	}
	b.setSyncErr(errors.New("failed to commit emergency filters"))
	if err := c.stop(); err == nil || !sess.Running() || !b.HasDynamicPermits() {
		t.Fatalf("ordinary stop: err=%v running=%v ops=%v", err, sess.Running(), b.snapshotOps())
	}
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.startMu.Lock()
	err := c.stopLocked()
	c.startMu.Unlock()
	if err != nil || sess.Running() || guardStops.Load() != 0 {
		t.Fatalf("shutdown: err=%v running=%v guard stops=%d", err, sess.Running(), guardStops.Load())
	}
}

func TestPrearmStartArmStopAndDisable(t *testing.T) {
	b := &fakePrearmKSBackend{}
	c, fw, guardStarts, guardStops := newPrearmTestController(t, b)
	defer c.shutdown()

	// Before capture starts: persistent hard block installed, not armed.
	if err := c.syncKill(); err != nil {
		t.Fatalf("initial syncKill: %v", err)
	}
	if fw.Armed() || !reflect.DeepEqual(fw.Blocked(), []string{`C:\Apps\app.exe`}) {
		t.Fatalf("before start: Armed=%v Blocked=%v", fw.Armed(), fw.Blocked())
	}

	// Start capture: Arm is called (not Unblock), standby+permit active, guard running.
	sessDone := make(chan struct{})
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() { stopOnce.Do(func() { close(sessDone) }) }, sessDone)
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		return sess, nil
	}
	if err := c.start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	if !fw.Armed() || len(fw.Blocked()) != 0 || b.clears() != 0 || guardStarts.Load() != 1 {
		t.Fatalf("after start: Armed=%v Blocked=%v clears=%d guardStarts=%d", fw.Armed(), fw.Blocked(), b.clears(), guardStarts.Load())
	}

	// Stop capture: Block restores hard blocks, disarms standby, stops guard.
	if err := c.stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if fw.Armed() || !reflect.DeepEqual(fw.Blocked(), []string{`C:\Apps\app.exe`}) || guardStops.Load() != 1 {
		t.Fatalf("after stop: Armed=%v Blocked=%v guardStops=%d", fw.Armed(), fw.Blocked(), guardStops.Load())
	}

	// Disable KS: Unblock clears everything and stops guard.
	c.mu.Lock()
	c.cfg.Rules[0].KillSwitch = func() *bool { v := false; return &v }()
	c.cfg.KillSwitch = false
	c.mu.Unlock()
	if err := c.syncKill(); err != nil {
		t.Fatalf("disable KS syncKill: %v", err)
	}
	if fw.Armed() || len(fw.Blocked()) != 0 || b.clears() != 1 {
		t.Fatalf("after disable KS: Armed=%v Blocked=%v clears=%d", fw.Armed(), fw.Blocked(), b.clears())
	}
}

func TestPrearmFailClosedOnCaptureLossAndErrors(t *testing.T) {
	t.Run("CaptureLostBeforeLiftBlocksFailClosed", func(t *testing.T) {
		b := &fakePrearmKSBackend{}
		c, fw, _, guardStops := newPrearmTestController(t, b)
		if err := fw.Block([]string{`C:\Apps\app.exe`}); err != nil {
			t.Fatal(err)
		}
		sessDone := make(chan struct{})
		sess := rt.NewFakeSession(func() {}, sessDone)
		c.mu.Lock()
		c.sess = sess
		c.mu.Unlock()

		// Simulate capture dying right before beforeLift runs inside Arm.
		b.onArm = func([]string) {
			close(sessDone)
		}
		if err := c.syncKill(); err != nil {
			t.Fatalf("syncKill err = %v, want nil (blocked fail-closed)", err)
		}
		if fw.Armed() || b.clears() != 0 || !reflect.DeepEqual(fw.Blocked(), []string{`C:\Apps\app.exe`}) {
			t.Fatalf("capture loss beforeLift did not fail closed: Armed=%v clears=%d Blocked=%v", fw.Armed(), b.clears(), fw.Blocked())
		}
		if guardStops.Load() != 1 {
			t.Fatalf("guardStops = %d after fail-closed Block, want 1", guardStops.Load())
		}
	})

	t.Run("KSDisabledBeforeLiftUnblocksCleanly", func(t *testing.T) {
		b := &fakePrearmKSBackend{}
		c, fw, _, guardStops := newPrearmTestController(t, b)
		if err := fw.Block([]string{`C:\Apps\app.exe`}); err != nil {
			t.Fatal(err)
		}
		sessDone := make(chan struct{})
		defer close(sessDone)
		sess := rt.NewFakeSession(func() {}, sessDone)
		c.mu.Lock()
		c.sess = sess
		c.mu.Unlock()

		b.onArm = func([]string) {
			c.mu.Lock()
			c.cfg.Rules[0].KillSwitch = func() *bool { v := false; return &v }()
			c.cfg.KillSwitch = false
			c.mu.Unlock()
		}
		if err := c.syncKill(); err != nil {
			t.Fatalf("syncKill err = %v", err)
		}
		if fw.Armed() || b.clears() != 1 || len(fw.Blocked()) != 0 || guardStops.Load() != 1 {
			t.Fatalf("KS disabled beforeLift: Armed=%v clears=%d Blocked=%v guardStops=%d", fw.Armed(), b.clears(), fw.Blocked(), guardStops.Load())
		}
	})

	t.Run("DynamicArmErrorFailsClosedWithLiveGuardAndCapture", func(t *testing.T) {
		b := &fakePrearmKSBackend{armErr: killswitch.NewDynamicArmError(errors.New("dyn open failed"))}
		c, fw, guardStarts, guardStops := newPrearmTestController(t, b)
		if err := fw.Block([]string{`C:\Apps\app.exe`}); err != nil {
			t.Fatal(err)
		}
		sessDone := make(chan struct{})
		defer close(sessDone)
		c.mu.Lock()
		c.sess = rt.NewFakeSession(func() {}, sessDone)
		c.mu.Unlock()

		if err := c.syncKill(); !killswitch.IsDynamicArmError(err) {
			t.Fatalf("syncKill() = %v, want DynamicArmError", err)
		}
		if fw.Armed() || c.ksClean || b.clears() != 0 || !reflect.DeepEqual(fw.Blocked(), []string{`C:\Apps\app.exe`}) {
			t.Fatalf("Armed=%v ksClean=%v clears=%d Blocked=%v", fw.Armed(), c.ksClean, b.clears(), fw.Blocked())
		}
		if guardStarts.Load() != 1 || guardStops.Load() != 0 {
			t.Fatalf("guard starts=%d stops=%d, want 1 start and 0 stops", guardStarts.Load(), guardStops.Load())
		}
	})

	t.Run("DynamicArmErrorWithoutGuardFailsClosed", func(t *testing.T) {
		b := &fakePrearmKSBackend{armErr: killswitch.NewDynamicArmError(errors.New("dyn open failed"))}
		c, fw, _, _ := newPrearmTestController(t, b)
		if err := fw.Block([]string{`C:\Apps\app.exe`}); err != nil {
			t.Fatal(err)
		}
		sessDone := make(chan struct{})
		defer close(sessDone)
		c.mu.Lock()
		c.sess = rt.NewFakeSession(func() {}, sessDone)
		c.mu.Unlock()

		// Simulate guard missing at the moment armOrFallbackLocked checks guardStop.
		c.ksMu.Lock()
		err := c.armOrFallbackLocked(fw, c.sess, []string{`C:\Apps\app.exe`})
		c.ksMu.Unlock()
		if err == nil {
			t.Fatal("expected error when guardStop is nil")
		}
		if b.clears() != 0 || !reflect.DeepEqual(fw.Blocked(), []string{`C:\Apps\app.exe`}) {
			t.Fatalf("DynamicArmError without guard must fail closed: clears=%d Blocked=%v", b.clears(), fw.Blocked())
		}
	})

	t.Run("PersistentArmErrorFailsClosedAndDisarms", func(t *testing.T) {
		b := &fakePrearmKSBackend{armErr: errors.New("persistent commit failed")}
		c, fw, _, guardStops := newPrearmTestController(t, b)
		if err := fw.Block([]string{`C:\Apps\app.exe`}); err != nil {
			t.Fatal(err)
		}
		sessDone := make(chan struct{})
		defer close(sessDone)
		c.mu.Lock()
		c.sess = rt.NewFakeSession(func() {}, sessDone)
		c.mu.Unlock()

		if err := c.syncKill(); err == nil {
			t.Fatal("expected error on persistent Arm failure")
		}
		if fw.Armed() || b.clears() != 0 || b.disarmCalls == 0 || guardStops.Load() != 0 || !reflect.DeepEqual(fw.Blocked(), []string{`C:\Apps\app.exe`}) {
			t.Fatalf("persistent Arm error must fail closed: Armed=%v clears=%d disarms=%d guardStops=%d Blocked=%v",
				fw.Armed(), b.clears(), b.disarmCalls, guardStops.Load(), fw.Blocked())
		}
		if c.ksSnapshot(true).Error == "" {
			t.Fatal("expected ksErr populated on Arm failure")
		}
	})

	t.Run("GuardStartFailurePreventsArmAndUnblock", func(t *testing.T) {
		b := &fakePrearmKSBackend{}
		c, fw, _, _ := newPrearmTestController(t, b)
		c.hooks.guard = func(string) (func(), error) {
			return nil, errors.New("guard spawn failed")
		}
		if err := fw.Block([]string{`C:\Apps\app.exe`}); err != nil {
			t.Fatal(err)
		}
		sessDone := make(chan struct{})
		defer close(sessDone)
		c.mu.Lock()
		c.sess = rt.NewFakeSession(func() {}, sessDone)
		c.mu.Unlock()

		if err := c.syncKill(); err == nil {
			t.Fatal("expected syncKill error when guard fails to start")
		}
		if len(b.armCalls) != 0 || b.clears() != 0 || !reflect.DeepEqual(fw.Blocked(), []string{`C:\Apps\app.exe`}) {
			t.Fatalf("guard start failure leaked protection: armCalls=%d clears=%d Blocked=%v", len(b.armCalls), b.clears(), fw.Blocked())
		}
	})
}

func TestPrearmBlockNowBlockFastAndDiscoveredTarget(t *testing.T) {
	// blockNow and blockFast must Disarm BEFORE Block (Sync).
	b := &fakePrearmKSBackend{}
	c, fw, _, _ := newPrearmTestController(t, b)
	sessDone := make(chan struct{})
	defer close(sessDone)
	c.mu.Lock()
	c.sess = rt.NewFakeSession(func() {}, sessDone)
	c.mu.Unlock()

	if err := c.syncKill(); err != nil {
		t.Fatalf("syncKill: %v", err)
	}
	b.mu.Lock()
	b.ops = nil
	b.mu.Unlock()

	c.blockNow()
	if ops := b.snapshotOps(); len(ops) < 2 || ops[0] != "disarm" || ops[1] != "sync" {
		t.Fatalf("blockNow ops = %v, want [disarm sync ...]", ops)
	}

	// Re-arm, then test noteKillTarget + flushDiscoveredTargets re-arms with merged targets.
	if err := c.syncKill(); err != nil {
		t.Fatalf("re-arm syncKill: %v", err)
	}
	b.mu.Lock()
	beforeArms := len(b.armCalls)
	b.mu.Unlock()

	c.noteKillTarget(`C:\Apps\child.exe`)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		b.mu.Lock()
		got := len(b.armCalls)
		b.mu.Unlock()
		if got > beforeArms {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	b.mu.Lock()
	if len(b.armCalls) <= beforeArms {
		b.mu.Unlock()
		t.Fatal("flushDiscoveredTargets did not re-arm with discovered target")
	}
	lastArm := b.armCalls[len(b.armCalls)-1]
	b.mu.Unlock()
	if !reflect.DeepEqual(lastArm, []string{`C:\Apps\app.exe`, `C:\Apps\child.exe`}) {
		t.Fatalf("re-arm targets = %v, want [C:\\Apps\\app.exe C:\\Apps\\child.exe]", lastArm)
	}

	// blockFast disarms before Sync.
	b.mu.Lock()
	b.ops = nil
	b.mu.Unlock()
	if err := c.blockFast(); err != nil {
		t.Fatalf("blockFast: %v", err)
	}
	if ops := b.snapshotOps(); len(ops) < 2 || ops[0] != "disarm" || ops[1] != "sync" {
		t.Fatalf("blockFast ops = %v, want [disarm sync ...]", ops)
	}
	if fw.Armed() {
		t.Fatal("fw.Armed() still true after blockFast")
	}
}

func TestKS02DynamicArmErrorFailsClosed(t *testing.T) {
	const app = `C:\Apps\app.exe`

	setup := func(t *testing.T) (*fakePrearmKSBackend, *controller, *killswitch.Firewall, *atomic.Int32) {
		t.Helper()
		b := &fakePrearmKSBackend{armErr: killswitch.NewDynamicArmError(errors.New("dyn open failed"))}
		c, fw, _, guardStops := newPrearmTestController(t, b)
		if err := fw.Block([]string{app}); err != nil {
			t.Fatal(err)
		}
		sessDone := make(chan struct{})
		t.Cleanup(func() { close(sessDone) })
		c.mu.Lock()
		c.sess = rt.NewFakeSession(func() {}, sessDone)
		c.mu.Unlock()
		return b, c, fw, guardStops
	}

	t.Run("PreservesPersistentBlocksOnDynamicArmError", func(t *testing.T) {
		b, c, fw, _ := setup(t)
		var finished int
		c.hooks.finishTransfer = func() error {
			finished++
			return nil
		}
		c.updateResume = true

		err := c.syncKill()
		if err == nil {
			t.Errorf("syncKill() err = nil, want non-nil DynamicArmError")
		}
		if b.clears() != 0 {
			t.Errorf("b.clears() = %d, want 0 (Unblock must not be called)", b.clears())
		}
		if !reflect.DeepEqual(fw.Blocked(), []string{app}) {
			t.Errorf("fw.Blocked() = %v, want [%s]", fw.Blocked(), app)
		}
		if fw.Armed() {
			t.Errorf("fw.Armed() = true, want false")
		}
		if c.ksClean {
			t.Errorf("c.ksClean = true, want false")
		}
		if snapErr := c.ksSnapshot(true).Error; snapErr == "" {
			t.Errorf("c.ksSnapshot(true).Error = %q, want non-empty", snapErr)
		}
		if finished != 0 {
			t.Errorf("finishTransfer called %d times, want 0", finished)
		}
		if !c.updateResume {
			t.Errorf("c.updateResume = false, want true")
		}
	})

	t.Run("RecoversOnNextSyncWhenArmSucceeds", func(t *testing.T) {
		b, c, fw, _ := setup(t)
		var finished int
		c.hooks.finishTransfer = func() error {
			finished++
			return nil
		}
		c.updateResume = true

		if err := c.syncKill(); err == nil {
			t.Fatalf("initial syncKill() err = nil, want DynamicArmError before recovery")
		}

		b.mu.Lock()
		b.armErr = nil
		b.mu.Unlock()

		if err := c.syncKill(); err != nil {
			t.Fatalf("recovery syncKill() err = %v, want nil", err)
		}
		if !fw.Armed() {
			t.Errorf("fw.Armed() = false, want true")
		}
		if !c.ksClean {
			t.Errorf("c.ksClean = false, want true")
		}
		if snapErr := c.ksSnapshot(true).Error; snapErr != "" {
			t.Errorf("c.ksSnapshot(true).Error = %q, want empty", snapErr)
		}
		if finished != 1 {
			t.Errorf("finishTransfer called %d times, want 1", finished)
		}
		if c.updateResume {
			t.Errorf("c.updateResume = true, want false")
		}
	})

	t.Run("DisablingKSAfterDynamicArmErrorUnblocksCleanly", func(t *testing.T) {
		b, c, fw, guardStops := setup(t)
		if err := c.syncKill(); err == nil {
			t.Fatalf("initial syncKill() err = nil, want DynamicArmError before disabling KS")
		}

		falseVal := false
		c.mu.Lock()
		c.cfg.KillSwitch = false
		c.cfg.Rules[0].KillSwitch = &falseVal
		c.mu.Unlock()

		if err := c.syncKill(); err != nil {
			t.Fatalf("disable KS syncKill() err = %v, want nil", err)
		}
		if b.clears() != 1 {
			t.Errorf("b.clears() = %d, want 1", b.clears())
		}
		if len(fw.Blocked()) != 0 {
			t.Errorf("fw.Blocked() = %v, want empty", fw.Blocked())
		}
		if fw.Armed() {
			t.Errorf("fw.Armed() = true, want false")
		}
		if !c.ksClean {
			t.Errorf("c.ksClean = false, want true")
		}
		if guardStops.Load() != 1 {
			t.Errorf("guardStops = %d, want 1", guardStops.Load())
		}
	})
}

func TestGlobalKillScope(t *testing.T) {
	cfg := &config.Config{GlobalProxy: "web", KillSwitch: true}
	c := &controller{cfg: cfg, globalSession: true}
	if !killWanted(c.killConfigLocked()) {
		t.Fatal("no global guard")
	}
	paths, _ := killTargets(cfg)
	if !reflect.DeepEqual(paths, []string{killswitch.GlobalTarget}) || !reflect.DeepEqual(paths, fastKillTargets(cfg)) {
		t.Fatal(paths)
	}
	c.globalSession = false
	if killWanted(c.killConfigLocked()) || cfg.GlobalProxy == "" {
		t.Fatal("clean stop did not release scope")
	}
}

func TestGlobalPrearmCleanStop(t *testing.T) {
	b := &fakePrearmKSBackend{}
	c, fw, _, _ := newPrearmTestController(t, b)
	c.cfg.GlobalProxy = "p"
	c.cfg.Rules = nil
	c.ksTargets = nil
	done := make(chan struct{})
	var once sync.Once
	sess := rt.NewFakeSession(func() {
		once.Do(func() {
			if b.HasDynamicPermits() {
				t.Error("capture stopped before disarm")
			}
			close(done)
		})
	}, done)
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		return sess, nil
	}
	defer c.shutdown()
	if err := c.start(); err != nil {
		t.Fatal(err)
	}
	if !fw.Armed() || !reflect.DeepEqual(b.armCalls[0], []string{killswitch.GlobalTarget}) {
		t.Fatalf("global arm %v", b.armCalls)
	}
	if err := c.stop(); err != nil {
		t.Fatal(err)
	}
	if fw.Armed() || len(fw.Blocked()) != 0 {
		t.Fatal("global WFP filter left after clean stop")
	}
	c.blockNow()
	if len(fw.Blocked()) != 0 || len(c.knownKillTargets(c.killConfigLocked())) != 0 {
		t.Fatal("late failure restored stale global scope")
	}
}
