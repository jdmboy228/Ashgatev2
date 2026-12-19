package gui

import (
	"errors"
	"slices"
	"testing"

	"ashgate/internal/config"
	"ashgate/internal/golden"
	"ashgate/internal/killswitch"
	rt "ashgate/internal/runtime"
)

func TestWFPGoldenCleanStop(t *testing.T) {
	for _, apps := range []bool{true, false} {
		name := "wfp_stop_apps"
		if !apps {
			name = "wfp_stop_global_only"
		}
		t.Run(name, func(t *testing.T) {
			b := &fakePrearmKSBackend{}
			c, fw, starts, stops := newPrearmTestController(t, b)
			defer c.stopGuardLocked()
			if !apps {
				c.cfg.Rules = nil
			}
			c.ksTargets = func(cfg *config.Config) ([]string, []string) { return fastKillTargets(cfg), nil }
			c.globalSession = true
			done := make(chan struct{})
			type stage struct {
				Phase                   string
				Blocked, GuardTargets   []string
				Permits                 bool
				GuardStarts, GuardStops int32
			}
			var stages []stage
			record := func(phase string) {
				stages = append(stages, stage{phase, fw.Blocked(), loadTargets(c.ksState()), b.HasDynamicPermits(), starts.Load(), stops.Load()})
			}
			c.sess = rt.NewFakeSession(func() {
				record("capture stopping")
				if fw.Armed() || b.HasDynamicPermits() || !slices.Contains(fw.Blocked(), killswitch.GlobalTarget) {
					t.Error("capture lost global protection before stop")
				}
				close(done)
			}, done)
			change := func(phase, proxy string) {
				c.cfg.GlobalProxy = proxy
				if err := c.syncKill(); err != nil {
					t.Fatal(err)
				}
				record(phase)
			}
			if apps {
				change("apps", "")
				change("global", "p")
				change("back to apps", "")
			}
			change("global before stop", "p")
			if apps {
				b.setSyncErr(errors.New("synthetic block failure"))
				if err := c.stop(); err == nil || !c.sess.Running() || !b.HasDynamicPermits() {
					t.Fatal("failed emergency sync must keep capture running")
				}
				record("stop rejected")
				b.setSyncErr(nil)
			}
			if err := c.stop(); err != nil {
				t.Fatal(err)
			}
			record("stopped")
			c.blockNow()
			record("late failure")
			want := fastKillTargets(c.killConfigLocked())
			if !slices.Equal(fw.Blocked(), want) || slices.Contains(want, killswitch.GlobalTarget) || apps && len(want) != 1 {
				t.Fatalf("unexpected stop targets %v", fw.Blocked())
			}
			golden.Check(t, name, struct {
				Stages     []stage
				ArmTargets [][]string
				Operations []string
			}{stages, b.armCalls, b.snapshotOps()})
		})
	}
}
