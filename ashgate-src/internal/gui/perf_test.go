package gui

import (
	"path/filepath"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/killswitch"
	"ashgate/internal/logbuf"
)

// TestIdleLoopsNoWakeups verifies N20: when there are no subscriptions and
// Kill Switch is disabled (clean), neither subsLoop nor ksLoop fires periodic
// timer wakeups.
func TestIdleLoopsNoWakeups(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.KillSwitch = false
	logs, err := logbuf.New(50, "")
	if err != nil {
		t.Fatal(err)
	}
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
	c := newController(filepath.Join(dir, "config.json"), cfg, logs, hooks{
		firewall: fw,
		guard:    func(string) (func(), error) { return func() {}, nil },
	})
	defer c.shutdown()

	// Wait > 2.5 * subTick (250ms): previously subsLoop fired 2-3 times here.
	time.Sleep(650 * time.Millisecond)
	if got := c.subTicks.Load(); got != 0 {
		t.Fatalf("idle subsLoop fired %d ticks with 0 subscriptions, want 0", got)
	}
	if got := c.ksTicks.Load(); got != 0 {
		t.Fatalf("idle ksLoop fired %d ticks with Kill Switch disabled, want 0", got)
	}
}
