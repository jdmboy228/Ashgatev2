package gui

import (
	"ashgate/internal/config"
	"ashgate/internal/killswitch"
	rt "ashgate/internal/runtime"
	"path/filepath"
	"testing"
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
