package gui

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/killswitch"
	"ashgate/internal/logbuf"
	"ashgate/internal/probe"
	rt "ashgate/internal/runtime"
	"ashgate/internal/vless"
)

func TestUpdateKeepsTemporaryBlocksUntilCapture(t *testing.T) {
	b := &fakeKSBackend{}
	fw := killswitch.NewWithBackend("", b)
	target := filepath.Join(t.TempDir(), "synthetic.exe")
	if err := fw.Block([]string{target}); err != nil {
		t.Fatal(err)
	}
	finished := 0
	c := &controller{cfg: &config.Config{}, hooks: hooks{firewall: fw, finishTransfer: func() error { finished++; return nil }}, updateLeaving: true}
	check := func() {
		t.Helper()
		if err := c.syncKill(); err != nil {
			t.Fatal(err)
		}
		if finished != 0 || b.clears() != 0 || len(fw.Blocked()) != 1 {
			t.Fatal("temporary filters removed during restart")
		}
	}
	check()
	c.updateLeaving = false
	c.updateResume = true
	check()
	done := make(chan struct{})
	defer close(done)
	c.sess = rt.NewFakeSession(func() {}, done)
	if err := c.syncKill(); err != nil {
		t.Fatal(err)
	}
	if finished != 1 || b.clears() != 1 || c.updateResume {
		t.Fatal("temporary filters not released after capture")
	}
}

func TestKS05UpdateResumeUnsticksOnFailureAndStop(t *testing.T) {
	newTestCtrl := func(t *testing.T, b killswitch.Backend, target string) (*controller, *killswitch.Firewall, *atomic.Int32, *atomic.Int32, *int) {
		t.Helper()
		dir := t.TempDir()
		fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)
		trueVal := true
		cfg := config.Default()
		cfg.KillSwitch = true
		cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
		cfg.Rules = []config.Rule{{Process: target, Action: "proxy", Proxy: "p", KillSwitch: &trueVal}}

		var guardStarts, guardStops atomic.Int32
		finished := 0
		c := &controller{
			path:         filepath.Join(dir, "config.json"),
			cfg:          cfg,
			checks:       map[string]probe.Report{},
			bridgeSt:     map[string]vless.Status{},
			bridges:      vless.NewManager(),
			done:         make(chan struct{}),
			loopDone:     make(chan struct{}),
			ksDebounce:   25 * time.Millisecond,
			updateResume: true,
			ksTargets: func(cfg *config.Config) ([]string, []string) {
				if !killWanted(cfg) {
					return nil, nil
				}
				return []string{target}, nil
			},
			hooks: hooks{
				firewall: fw,
				finishTransfer: func() error {
					finished++
					return nil
				},
				guard: func(string) (func(), error) {
					guardStarts.Add(1)
					return func() { guardStops.Add(1) }, nil
				},
			},
		}
		t.Cleanup(c.shutdown)
		return c, fw, &guardStarts, &guardStops, &finished
	}

	disableKS := func(c *controller) {
		falseVal := false
		c.mu.Lock()
		c.cfg.KillSwitch = false
		c.cfg.Rules[0].KillSwitch = &falseVal
		c.mu.Unlock()
	}

	t.Run("StartFailureReconcilesKSAndAllowsConfigChanges", func(t *testing.T) {
		oldApp := filepath.Join(t.TempDir(), "oldApp.exe")
		newApp := filepath.Join(t.TempDir(), "newApp.exe")
		b := &fakeKSBackend{}
		c, fw, _, _, finished := newTestCtrl(t, b, newApp)
		if err := fw.Block([]string{oldApp}); err != nil {
			t.Fatal(err)
		}
		c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
			return nil, errors.New("windivert open failed")
		}

		if err := c.start(); err == nil {
			t.Fatal("c.start() err = nil, want error")
		}
		c.ksMu.Lock()
		resume := c.updateResume
		c.ksMu.Unlock()
		if resume {
			t.Errorf("c.updateResume = true after start failure, want false")
		}
		if c.updateCaptureReady() {
			t.Errorf("c.updateCaptureReady() = true after start failure, want false")
		}
		if got := fw.Blocked(); !reflect.DeepEqual(got, []string{newApp}) {
			t.Errorf("fw.Blocked() = %v, want [%s] (not %s)", got, newApp, oldApp)
		}
		if *finished != 1 {
			t.Errorf("finishTransfer called %d times, want 1", *finished)
		}

		disableKS(c)
		if err := c.syncKill(); err != nil {
			t.Fatalf("disable KS syncKill() err = %v, want nil", err)
		}
		if got := fw.Blocked(); len(got) != 0 {
			t.Errorf("fw.Blocked() after disabling KS = %v, want empty", got)
		}
	})

	t.Run("StartFailureWithBlockErrorKeepsTransferFailClosed", func(t *testing.T) {
		oldApp := filepath.Join(t.TempDir(), "oldApp.exe")
		newApp := filepath.Join(t.TempDir(), "newApp.exe")
		b := &fakeKSBackend{}
		c, fw, _, _, finished := newTestCtrl(t, b, newApp)
		if err := fw.Block([]string{oldApp}); err != nil {
			t.Fatal(err)
		}
		b.setSyncErr(errors.New("bfe service stopped"))
		c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
			return nil, errors.New("windivert open failed")
		}

		if err := c.start(); err == nil {
			t.Fatal("c.start() err = nil, want error")
		}
		c.ksMu.Lock()
		resume := c.updateResume
		c.ksMu.Unlock()
		if resume {
			t.Errorf("c.updateResume = true after start failure, want false")
		}
		if *finished != 0 {
			t.Errorf("finishTransfer called %d times, want 0 (fail-closed on Block error)", *finished)
		}
		if got := fw.Blocked(); !reflect.DeepEqual(got, []string{oldApp}) {
			t.Errorf("fw.Blocked() = %v, want preserved [%s]", got, oldApp)
		}
		if snapErr := c.ksSnapshot(true).Error; snapErr == "" {
			t.Errorf("c.ksSnapshot(true).Error = %q, want non-empty", snapErr)
		}
	})

	t.Run("StopAfterDynamicArmErrorClearsResumeStopsGuardAndAllowsDisable", func(t *testing.T) {
		oldApp := filepath.Join(t.TempDir(), "oldApp.exe")
		app := filepath.Join(t.TempDir(), "app.exe")
		b := &fakePrearmKSBackend{armErr: killswitch.NewDynamicArmError(errors.New("dyn open failed"))}
		c, fw, guardStarts, guardStops, finished := newTestCtrl(t, b, app)
		if err := fw.Block([]string{oldApp}); err != nil {
			t.Fatal(err)
		}
		sessDone := make(chan struct{})
		var stopOnce sync.Once
		sess := rt.NewFakeSession(func() { stopOnce.Do(func() { close(sessDone) }) }, sessDone)
		c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
			return sess, nil
		}

		if err := c.start(); err != nil {
			t.Fatalf("c.start() err = %v, want nil", err)
		}
		if got := guardStarts.Load(); got != 1 {
			t.Fatalf("after start: guardStarts = %d, want 1", got)
		}
		c.ksMu.Lock()
		resumeAfterStart := c.updateResume
		c.ksMu.Unlock()
		if !resumeAfterStart {
			t.Fatalf("after start with DynamicArmError: c.updateResume = false, want true")
		}

		if err := c.stop(); err != nil {
			t.Fatalf("c.stop() err = %v, want nil", err)
		}
		c.ksMu.Lock()
		resumeAfterStop := c.updateResume
		c.ksMu.Unlock()
		if resumeAfterStop {
			t.Errorf("after stop: c.updateResume = true, want false")
		}
		if got := guardStops.Load(); got != 1 {
			t.Errorf("after stop: guardStops = %d, want 1", got)
		}
		if got := fw.Blocked(); !reflect.DeepEqual(got, []string{app}) {
			t.Errorf("after stop: fw.Blocked() = %v, want [%s]", got, app)
		}
		if *finished != 1 {
			t.Errorf("after stop: finishTransfer called %d times, want 1", *finished)
		}

		disableKS(c)
		if err := c.syncKill(); err != nil {
			t.Fatalf("disable KS syncKill() err = %v, want nil", err)
		}
		if got := fw.Blocked(); len(got) != 0 {
			t.Errorf("after disabling KS: fw.Blocked() = %v, want empty", got)
		}
	})
}
