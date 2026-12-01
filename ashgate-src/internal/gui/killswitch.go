package gui

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/killswitch"
	"ashgate/internal/logging"
	"ashgate/internal/process"
	"ashgate/internal/rules"
	rt "ashgate/internal/runtime"
)

// ksView is the kill switch as the window shows it.
type ksView struct {
	On      bool     `json:"on"`
	Blocked []string `json:"blocked"`
	Missing []string `json:"missing,omitempty"`
	Error   string   `json:"error,omitempty"`
}

const ksEvery = 15 * time.Second

// ksLoop keeps the firewall rules in step with the config and with the
// processes that start while capture is stopped.
func (c *controller) ksLoop() {
	defer logging.Recover(context.Background(), "gui.ks-loop")
	_ = c.syncKill()
	t := time.NewTicker(ksEvery)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
			_ = c.syncKill()
		}
	}
}

// killTargets lists the programs that proxy rules with the kill switch
// cover: exact path rules, running and installed images that a name or
// mask rule matches, and running processes that inherit such a rule from
// a parent. missing lists rules with no known executable.
func killTargets(cfg *config.Config) (paths, missing []string) {
	eff := cfg.EffectiveRules()
	set := rules.Compile(eff)
	seen := map[string]bool{}
	add := func(p string) {
		if k := strings.ToLower(p); p != "" && !seen[k] {
			seen[k] = true
			paths = append(paths, p)
		}
	}
	running := process.Snapshot()
	for _, p := range running {
		if d := set.Match(p); d.Action == "proxy" && d.KillSwitch {
			add(p.Path)
		}
	}
	var installed []process.Installed
	var flat []rules.Process
	for _, r := range eff {
		if !r.IsEnabled() || r.Action != "proxy" || !r.RuleKillSwitch() {
			continue
		}
		raw := strings.Trim(strings.TrimSpace(r.Process), `"`)
		if rules.IsPath(raw) && !strings.ContainsAny(raw, "*?") {
			add(strings.TrimPrefix(raw, `\\?\`))
			continue
		}
		one := rules.Compile([]config.Rule{r})
		found := false
		if flat == nil {
			flat = flatProcs(running)
		}
		for _, p := range flat {
			if one.Match(p).Action != "" {
				found = true
				break
			}
		}
		if installed == nil {
			installed = process.InstalledApps()
		}
		for _, a := range installed {
			if one.Match(rules.Process{Name: rules.Base(a.Path), Path: a.Path}).Action != "" {
				add(a.Path)
				found = true
			}
		}
		if !found {
			missing = append(missing, raw)
		}
	}
	return paths, missing
}

// killWanted reports whether any enabled proxy rule has the kill switch.
func killWanted(cfg *config.Config) bool {
	for _, r := range cfg.EffectiveRules() {
		if r.IsEnabled() && r.Action == "proxy" && r.RuleKillSwitch() {
			return true
		}
	}
	return false
}

// captureActiveLocked reports whether sess is still the controller's active,
// capturing session. A failed session still tears down (Running) but captures
// nothing; a closing or stopping controller never lifts the block.
// Callers hold c.mu.
func (c *controller) captureActiveLocked(sess *rt.Session) bool {
	return sess != nil && c.sess == sess && sess.Running() && !c.stopping && !c.closed && !closed(sess.Failed())
}

// currentActiveLocked returns c.sess and whether it is currently capturing.
// Callers hold c.mu.
func (c *controller) currentActiveLocked() (*rt.Session, bool) {
	return c.sess, c.captureActiveLocked(c.sess)
}

func (c *controller) resolveKillTargets(cfg *config.Config) (paths, missing []string) {
	c.mu.Lock()
	fn := c.ksTargets
	c.mu.Unlock()
	if fn != nil {
		return fn(cfg)
	}
	return killTargets(cfg)
}

func (c *controller) beforeUnblockHook() func() {
	c.mu.Lock()
	fn := c.ksBeforeUnblock
	c.mu.Unlock()
	return fn
}

func sameKillRules(a, b *config.Config) bool {
	if a == nil || b == nil {
		return a == b
	}
	return reflect.DeepEqual(a.EffectiveRules(), b.EffectiveRules())
}

func joinKillErr(base, next error) error {
	if next == nil {
		return base
	}
	if base == nil || errors.Is(base, killswitch.ErrUnsupported) {
		return next
	}
	if errors.Is(next, killswitch.ErrUnsupported) {
		return base
	}
	return errors.Join(base, next)
}

// blockFailClosedLocked installs firewall block rules and stops the external
// guard only when blocking succeeded (or killswitch is unsupported).
// Callers hold c.ksMu.
func (c *controller) blockFailClosedLocked(fw *killswitch.Firewall, paths []string) error {
	c.ksClean = false
	err := fw.Block(paths)
	if err == nil || errors.Is(err, killswitch.ErrUnsupported) {
		c.stopGuardLocked()
	} else if c.guardStop != nil {
		logging.Error(c.baseCtx(), "killswitch", logging.EventKillSwitchSync,
			"kill switch block failed; keeping guard active", err)
	} else {
		logging.Warn(c.baseCtx(), "killswitch", logging.EventKillSwitchSync,
			"kill switch block failed", "err", err)
	}
	return err
}

// syncKill applies the kill switch for the current state: rules absent
// while capture runs (they would block the proxy too), present otherwise.
func (c *controller) syncKill() error {
	fw := c.hooks.firewall
	if fw == nil {
		return nil
	}
	c.mu.Lock()
	cfg := cloneCfg(c.cfg)
	c.mu.Unlock()
	wanted := killWanted(cfg)

	// Scan targets before acquiring ksMu so a slow process/app scan never
	// delays blockNow() when capture fails mid-sync.
	var paths, missing []string
	var resolved bool
	if wanted {
		paths, missing = c.resolveKillTargets(cfg)
		resolved = true
	}

	c.ksMu.Lock()
	defer c.ksMu.Unlock()

	c.mu.Lock()
	nowCfg := cloneCfg(c.cfg)
	sess, running := c.currentActiveLocked()
	c.mu.Unlock()
	nowWanted := killWanted(nowCfg)

	if nowWanted && (!resolved || !sameKillRules(cfg, nowCfg)) {
		paths, missing = c.resolveKillTargets(nowCfg)
	}

	var err error
	switch {
	case !nowWanted:
		missing = nil
		if !c.ksClean || len(fw.Blocked()) > 0 {
			err = fw.Unblock()
			if err == nil {
				c.ksClean = true
			}
		}
		c.stopGuardLocked()
	case running:
		// The guard blocks these if Ashgate dies while capturing.
		err = c.saveTargetsLocked(paths)
		if c.guardStop == nil && err == nil {
			if c.hooks.guard != nil {
				c.guardStop, err = c.hooks.guard(c.ksState())
			} else {
				err = killswitch.ErrUnsupported
			}
		}
		guardOK := err == nil || errors.Is(err, killswitch.ErrUnsupported)
		if fn := c.beforeUnblockHook(); fn != nil {
			fn()
		}
		// Re-check capture liveness immediately before Unblock(): if capture
		// failed, stopped, or began shutting down during target scan/guard
		// startup, fail closed and never lift firewall rules.
		c.mu.Lock()
		stillRunning := c.captureActiveLocked(sess)
		stillCfg := cloneCfg(c.cfg)
		c.mu.Unlock()
		stillWanted := killWanted(stillCfg)
		switch {
		case !stillRunning && !stillWanted:
			missing = nil
			if !c.ksClean || len(fw.Blocked()) > 0 {
				uerr := fw.Unblock()
				err = joinKillErr(err, uerr)
				if uerr == nil {
					c.ksClean = true
				}
			}
			c.stopGuardLocked()
		case !stillRunning && stillWanted:
			if !sameKillRules(nowCfg, stillCfg) {
				paths, missing = c.resolveKillTargets(stillCfg)
			}
			err = joinKillErr(err, c.blockFailClosedLocked(fw, paths))
		case guardOK && (!c.ksClean || len(fw.Blocked()) > 0):
			if uerr := fw.Unblock(); uerr != nil {
				err = joinKillErr(err, uerr)
			} else {
				c.ksClean = true
			}
		}
	default:
		err = c.blockFailClosedLocked(fw, paths)
	}
	var retErr error
	c.mu.Lock()
	c.ksMissing = missing
	c.ksErr = ""
	if err != nil && !errors.Is(err, killswitch.ErrUnsupported) {
		c.ksErr = err.Error()
		retErr = err
	}
	c.mu.Unlock()
	return retErr
}

// blockNow is the kill switch the moment capture fails. The teardown that
// ends the session takes seconds (handles, workers, the driver), and
// finding the programs again takes long too: the targets saved for the
// guard are blocked at once, and the sync after the teardown completes it.
func (c *controller) blockNow() {
	fw := c.hooks.firewall
	if fw == nil {
		return
	}
	c.mu.Lock()
	cfg := cloneCfg(c.cfg)
	c.mu.Unlock()
	if !killWanted(cfg) {
		return
	}
	c.ksMu.Lock()
	defer c.ksMu.Unlock()
	c.ksClean = false
	saved := loadTargets(c.ksState())
	blocked := fw.Blocked()
	targets := make([]string, 0, len(saved)+len(blocked))
	targets = append(targets, saved...)
	targets = append(targets, blocked...)
	if len(targets) == 0 {
		targets, _ = killTargets(cfg)
	}
	err := fw.Block(targets)
	c.mu.Lock()
	c.ksErr = ""
	if err != nil && !errors.Is(err, killswitch.ErrUnsupported) {
		c.ksErr = err.Error()
	}
	c.mu.Unlock()
}

// closed reports a closed channel; a nil one never closes.
func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// saveTargetsLocked writes the guard's target list when it changed. The
// sync runs every 15 seconds while capturing; the list rarely changes.
// Callers hold ksMu.
func (c *controller) saveTargetsLocked(paths []string) error {
	key := "targets:" + strings.Join(paths, "\n") // non-empty even for no paths
	if key == c.ksSaved {
		return nil
	}
	if err := saveTargets(c.ksState(), paths); err != nil {
		return err
	}
	c.ksSaved = key
	return nil
}

// saveTargets and loadTargets are killswitch.SaveTargets and LoadTargets;
// tests replace them.
var (
	saveTargets = killswitch.SaveTargets
	loadTargets = killswitch.LoadTargets
)

func (c *controller) stopGuardLocked() {
	if c.guardStop != nil {
		c.guardStop()
		c.guardStop = nil
	}
}

func (c *controller) ksState() string {
	return killswitch.StatePath(c.path)
}

func (c *controller) ksSnapshot(on bool) ksView {
	v := ksView{On: on, Blocked: []string{}}
	if c.hooks.firewall != nil {
		v.Blocked = c.hooks.firewall.Blocked()
	}
	v.Missing = append(v.Missing, c.ksMissing...)
	v.Error = c.ksErr
	return v
}

// kickKill schedules a kill-switch sync. Saves come in bursts (each click
// on the Apps tab saves); one worker runs the sync once more after the
// burst instead of a full process scan per click.
func (c *controller) kickKill() {
	if c.hooks.firewall == nil {
		return
	}
	c.mu.Lock()
	c.ksPending = true
	start := !c.ksRunning
	c.ksRunning = true
	c.mu.Unlock()
	if !start {
		return
	}
	go func() {
		defer logging.Recover(context.Background(), "gui.ks-sync")
		for {
			c.mu.Lock()
			if !c.ksPending {
				c.ksRunning = false
				c.mu.Unlock()
				return
			}
			c.ksPending = false
			c.mu.Unlock()
			_ = c.syncKill()
		}
	}()
}
