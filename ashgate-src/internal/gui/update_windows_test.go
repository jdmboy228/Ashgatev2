package gui

import (
	"errors"
	"path/filepath"
	"testing"

	"ashgate/internal/config"
	"ashgate/internal/killswitch"
	rt "ashgate/internal/runtime"
)

func TestUpdateDrainsSaveAndRejectsLateRuleUntilFailure(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "client.exe")
	done := make(chan struct{})
	defer close(done)
	fw := killswitch.NewWithBackend("", &fakeKSBackend{})
	c := &controller{cfg: config.Default(), path: filepath.Join(dir, "config.json"), hooks: hooks{firewall: fw}, sess: rt.NewFakeSession(func() {}, done)}
	c.ksTargets = func(cfg *config.Config) ([]string, []string) {
		if cfg.KillSwitch && len(cfg.Rules) == 1 && cfg.Rules[0].Action == "proxy" {
			return []string{cfg.Rules[0].Process}, nil
		}
		return nil, nil
	}
	// A save already owns saveMu, but has not published the new config yet.
	c.saveMu.Lock()
	started := make(chan struct{})
	result := make(chan error, 1)
	failure := errors.New("synthetic handshake failure")
	go func() {
		close(started)
		result <- c.prepareUpdateWith(dir, "digest", func(string, string) (bool, error) { return false, nil },
			func(_, _, _ string, running, svc bool) error {
				if got := fw.Blocked(); !running || svc || len(got) != 1 || got[0] != target {
					t.Errorf("wrong update block: %v", got)
				}
				if err := c.replace(config.Default()); !errors.Is(err, errUpdateFrozen) {
					t.Errorf("save during handoff: %v", err)
				}
				return failure
			})
	}()
	<-started
	c.mu.Lock()
	c.cfg.Rules = []config.Rule{{Process: target, Action: "proxy"}}
	c.mu.Unlock()
	c.saveMu.Unlock()
	if err := <-result; !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if c.updateFrozen || c.updateLeaving || len(c.cfg.Rules) != 1 || len(fw.Blocked()) != 1 {
		t.Fatal("failed handoff lost protection or did not reopen saves")
	}
}
