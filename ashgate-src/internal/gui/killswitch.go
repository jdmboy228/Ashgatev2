package gui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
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
	On              bool     `json:"on"`
	Blocked         []string `json:"blocked"`
	Missing         []string `json:"missing,omitempty"`
	Error           string   `json:"error,omitempty"`
	FirewallWarning string   `json:"firewallWarning,omitempty"`
	FirewallNote    string   `json:"firewallNote,omitempty"`
}

const (
	ksEvery           = 15 * time.Second
	defaultKSDebounce = 1500 * time.Millisecond
	maxKSDiscovered   = 4096
	// ksFirewallWarnEvery repeats an unchanged BFE warning in the log
	// no more often than this.
	ksFirewallWarnEvery = 5 * time.Minute

	// Guard watchdog restart rate limits: first unexpected exit restarts
	// immediately; repeated deaths back off exponentially and are capped
	// within a rolling window so a broken environment cannot spin forever.
	defaultGuardBackoffBase  = 1 * time.Second
	defaultGuardBackoffMax   = 30 * time.Second
	defaultGuardStableAfter  = 30 * time.Second
	defaultGuardRateWindow   = 60 * time.Second
	defaultGuardMaxPerWindow = 5
)

func (c *controller) wakeKS() {
	if c == nil || c.ksWake == nil {
		return
	}
	select {
	case c.ksWake <- struct{}{}:
	default:
	}
}

func (c *controller) ksNeedsPoll() bool {
	c.ksMu.Lock()
	clean := c.ksClean
	c.ksMu.Unlock()
	c.mu.Lock()
	cfg := c.cfg
	ksErr := c.ksErr
	fwWarn := c.ksFirewallWarn
	c.mu.Unlock()
	if cfg != nil && killWanted(cfg) {
		return true
	}
	if c.hooks.firewall != nil && c.hooks.firewall.Armed() {
		return true
	}
	return !clean || ksErr != "" || fwWarn != ""
}

// ksLoop keeps the firewall rules in step with the config and with the
// processes that start while capture is stopped. When Kill Switch is disabled
// and firewall rules are clean, it sleeps on ksWake without periodic wakeups.
func (c *controller) ksLoop() {
	defer logging.Recover(context.Background(), "gui.ks-loop")
	_ = c.syncKill()
	var timer *time.Timer
	stopTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}
	defer stopTimer()
	for {
		select {
		case <-c.done:
			return
		default:
		}
		if !c.ksNeedsPoll() {
			stopTimer()
			select {
			case <-c.done:
				return
			case <-c.ksWake:
				continue
			}
		}
		if timer == nil {
			timer = time.NewTimer(ksEvery)
		} else {
			stopTimer()
			timer.Reset(ksEvery)
		}
		select {
		case <-c.done:
			return
		case <-c.ksWake:
			// Wake only re-evaluates ksNeedsPoll/timer: callers (kickKill,
			// start, stop) already run syncKill synchronously or via kickKill.
			continue
		case <-timer.C:
			c.ksTicks.Add(1)
			_ = c.syncKill()
		}
	}
}

// killTargets lists the programs that proxy rules with the kill switch
// cover: exact path rules, running and installed images that a name or
// mask rule matches, and running processes that inherit such a rule from
// a parent. missing lists rules with no known executable.
func killTargets(cfg *config.Config) (paths, missing []string) {
	if globalKill(cfg) {
		return []string{killswitch.GlobalTarget}, nil
	}
	eff := cfg.EffectiveRules()
	set := rules.Compile(eff)
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimPrefix(strings.TrimSpace(p), `\\?\`)
		if k := strings.ToLower(p); p != "" && !seen[k] {
			seen[k] = true
			paths = append(paths, p)
		}
	}
	running := defaultSnapshotter.Snapshot()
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
			add(raw)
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
		if rules.IsPath(raw) && strings.ContainsAny(raw, "*?") {
			pattern := strings.TrimPrefix(raw, `\\?\`)
			if filepath.IsAbs(pattern) {
				if matches, err := filepath.Glob(pattern); err == nil {
					for _, m := range matches {
						if !strings.HasSuffix(strings.ToLower(m), ".exe") {
							continue
						}
						if st, err := os.Stat(m); err == nil && !st.IsDir() {
							add(m)
							found = true
						}
					}
				}
			}
		}
		if !found {
			missing = append(missing, raw)
		}
	}
	sort.Strings(paths)
	return paths, missing
}

func globalKill(cfg *config.Config) bool {
	return cfg != nil && cfg.GlobalProxy != "" && cfg.KillSwitch
}

// killWanted reports whether any enabled proxy rule has the kill switch.
func killWanted(cfg *config.Config) bool {
	if globalKill(cfg) {
		return true
	}
	for _, r := range cfg.EffectiveRules() {
		if r.IsEnabled() && r.Action == "proxy" && r.RuleKillSwitch() {
			return true
		}
	}
	return false
}

// checkFirewallStatus records whether Windows Firewall can enforce the kill
// switch and warns in the log once when it cannot. The warning is repeated
// at most every ksFirewallWarnEvery; the 15-second sync loop calls this
// often, and a stopped firewall would otherwise flood the log.
func (c *controller) checkFirewallStatus(cfg *config.Config) {
	if c.hooks.firewallStatus == nil || !killWanted(cfg) {
		c.mu.Lock()
		prevWarn, prevNote := c.ksFirewallWarn, c.ksFirewallNote
		c.ksFirewallWarn = ""
		c.ksFirewallNote = ""
		c.ksLastFWWarn = ""
		c.ksLastFWWarnAt = time.Time{}
		c.mu.Unlock()
		if prevWarn != "" || prevNote != "" {
			c.notifyState()
		}
		return
	}
	st := c.hooks.firewallStatus()
	warn := st.Warning()
	note := st.Notice()
	key := ""
	switch {
	case warn != "":
		key = "warn:" + warn
	case st.Unknown():
		key = fmt.Sprintf("err:%s:%d:%v", st.Stage, st.ErrCode, st.Err)
	}
	c.mu.Lock()
	prevWarn, prevNote := c.ksFirewallWarn, c.ksFirewallNote
	c.ksFirewallWarn = warn
	c.ksFirewallNote = note
	due := false
	switch {
	case key == "":
		c.ksLastFWWarn = ""
		c.ksLastFWWarnAt = time.Time{}
	case key != c.ksLastFWWarn || time.Since(c.ksLastFWWarnAt) >= ksFirewallWarnEvery:
		c.ksLastFWWarn = key
		c.ksLastFWWarnAt = time.Now()
		due = true
	}
	c.mu.Unlock()
	if prevWarn != warn || prevNote != note {
		c.notifyState()
	}
	if !due {
		return
	}
	if warn != "" {
		logging.Warn(c.baseCtx(), "killswitch", logging.EventKillSwitchFirewallDisabled,
			"Windows Base Filtering Engine (BFE) is stopped; kill switch cannot block traffic",
			"bfe_running", st.BFERunning,
			"service_running", st.ServiceRunning,
			"disabled_profiles", st.DisabledProfiles,
			"warning", warn)
		return
	}
	if st.Unknown() {
		attrs := []any{
			"operation", "killswitch.firewall_status",
			"stage", st.Stage,
			"err", st.Err,
		}
		if st.ErrCode != 0 {
			attrs = append(attrs, "err_code", fmt.Sprintf("win32:%d", st.ErrCode))
		}
		logging.Warn(c.baseCtx(), "killswitch", logging.EventSysWinAPIError,
			"failed to check Windows BFE status", attrs...)
	}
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
	sess := c.sess
	readAuto := sess != nil && sess.Running() && (!c.closed || c.stopping)
	var extra []string
	if len(c.ksDiscovered) > 0 {
		extra = make([]string, 0, len(c.ksDiscovered))
		for _, p := range c.ksDiscovered {
			extra = append(extra, p)
		}
	}
	c.mu.Unlock()
	if fn != nil {
		paths, missing = fn(cfg)
	} else {
		paths, missing = killTargets(cfg)
	}
	if readAuto {
		for _, am := range sess.AutoMatches() {
			if am.Action == "proxy" && am.KillSwitch && am.Proc.Path != "" {
				extra = append(extra, am.Proc.Path)
			}
		}
	}
	if len(extra) > 0 {
		paths = mergeTargetPaths(paths, extra)
	}
	return paths, missing
}

// mergeTargetPaths deduplicates executable paths case-insensitively and
// returns them sorted so saveTargetsLocked keys stay stable across syncs.
func mergeTargetPaths(groups ...[]string) []string {
	seen := make(map[string]string)
	for _, g := range groups {
		for _, p := range g {
			p = strings.TrimPrefix(strings.TrimSpace(p), `\\?\`)
			if p == "" {
				continue
			}
			k := strings.ToLower(p)
			if _, ok := seen[k]; !ok {
				seen[k] = p
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for _, p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// noteKillTarget records a runtime-discovered executable path and schedules a
// debounced update of killswitch-targets.json so the guard stays current
// without waiting for the 15-second sync tick.
func (c *controller) noteKillTarget(path string) {
	if c == nil {
		return
	}
	path = strings.TrimPrefix(strings.TrimSpace(path), `\\?\`)
	if path == "" {
		return
	}
	key := strings.ToLower(path)
	c.mu.Lock()
	if _, ok := c.ksDiscovered[key]; ok {
		c.mu.Unlock()
		return
	}
	if !c.captureActiveLocked(c.sess) || !killWanted(c.cfg) {
		c.mu.Unlock()
		return
	}
	if c.ksDiscovered == nil {
		c.ksDiscovered = make(map[string]string, 16)
	} else if len(c.ksDiscovered) >= maxKSDiscovered {
		c.mu.Unlock()
		return
	}
	c.ksDiscovered[key] = path
	c.scheduleKillFlushLocked()
	c.mu.Unlock()
}

// scheduleKillFlushLocked arms the debounce timer to flush discovered targets.
// Callers hold c.mu.
func (c *controller) scheduleKillFlushLocked() {
	if c.closed {
		return
	}
	if c.ksFlushTimer != nil {
		c.ksFlushTimer.Stop()
	}
	c.ksFlushGen++
	gen := c.ksFlushGen
	delay := c.ksDebounce
	if delay <= 0 {
		delay = defaultKSDebounce
	}
	c.ksFlushTimer = time.AfterFunc(delay, func() {
		defer logging.Recover(context.Background(), "gui.ks-flush")
		c.mu.Lock()
		stale := c.closed || gen != c.ksFlushGen
		c.mu.Unlock()
		if stale {
			return
		}
		c.flushDiscoveredTargets()
	})
}

// stopKillFlushLocked cancels any pending debounced target flush.
// Callers hold c.mu.
func (c *controller) stopKillFlushLocked() {
	c.ksFlushGen++
	if c.ksFlushTimer != nil {
		c.ksFlushTimer.Stop()
		c.ksFlushTimer = nil
	}
}

// flushDiscoveredTargets merges saved targets with runtime-discovered paths
// and AutoMatches without running a heavy process/installed-apps scan.
func (c *controller) flushDiscoveredTargets() {
	if c == nil || c.path == "" {
		return
	}
	c.ksMu.Lock()
	defer c.ksMu.Unlock()

	c.mu.Lock()
	sess, running := c.currentActiveLocked()
	wanted := running && killWanted(c.cfg)
	var extra []string
	if wanted && len(c.ksDiscovered) > 0 {
		extra = make([]string, 0, len(c.ksDiscovered))
		for _, p := range c.ksDiscovered {
			extra = append(extra, p)
		}
	}
	c.mu.Unlock()
	if !wanted {
		return
	}

	for _, am := range sess.AutoMatches() {
		if am.Action == "proxy" && am.KillSwitch && am.Proc.Path != "" {
			extra = append(extra, am.Proc.Path)
		}
	}
	if len(extra) == 0 {
		return
	}

	saved := loadTargets(c.ksState())
	merged := mergeTargetPaths(saved, extra)
	if err := c.saveTargetsLocked(merged); err != nil {
		logging.Warn(c.baseCtx(), "killswitch", logging.EventKillSwitchSync,
			"kill switch target flush failed", "err", err)
		return
	}
	fw := c.hooks.firewall
	if fw != nil && fw.SupportsPrearm() && c.ksClean && c.guardStop != nil && !c.updateLeaving && !c.updateResume {
		c.mu.Lock()
		stillActive := c.captureActiveLocked(sess) && killWanted(c.cfg)
		c.mu.Unlock()
		if stillActive {
			if aerr := c.armOrFallbackLocked(fw, sess, merged); aerr != nil && !errors.Is(aerr, killswitch.ErrUnsupported) {
				logging.Warn(c.baseCtx(), "killswitch", logging.EventKillSwitchSync,
					"kill switch standby re-arm on discovered target failed", "err", aerr)
				c.mu.Lock()
				c.ksErr = aerr.Error()
				c.mu.Unlock()
				c.notifyState()
			}
		}
	}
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
	return globalKill(a) == globalKill(b) && reflect.DeepEqual(a.EffectiveRules(), b.EffectiveRules())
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

var errArmAborted = errors.New("kill switch: capture state changed before arm")

// armOrFallbackLocked pre-arms standby persistent hard blocks shadowed by
// process-scoped dynamic soft permits while capture is confirmed active.
//
// Failure handling:
//   - If capture stopped or KS was disabled before lifting hard blocks, fails
//     closed (or unblocks if KS was disabled) without ever lifting protection
//     for an inactive capture.
//   - On any other Arm error, closes the dynamic session and keeps persistent
//     blocks in place for the next retry.
//
// Callers hold c.ksMu.
func (c *controller) armOrFallbackLocked(fw *killswitch.Firewall, sess *rt.Session, paths []string) error {
	if len(paths) == 0 {
		if !c.ksClean || len(fw.Blocked()) > 0 || fw.Armed() {
			if err := fw.Unblock(); err != nil {
				return err
			}
			c.ksClean = true
		}
		return nil
	}

	beforeLift := func() error {
		c.mu.Lock()
		ok := c.captureActiveLocked(sess) && killWanted(c.cfg)
		c.mu.Unlock()
		if !ok {
			return errArmAborted
		}
		return nil
	}

	err := fw.Arm(paths, beforeLift)
	if err == nil {
		c.ksClean = true
		return nil
	}

	if errors.Is(err, errArmAborted) {
		c.mu.Lock()
		stillRunning := c.captureActiveLocked(sess)
		stillCfg := cloneCfg(c.cfg)
		c.mu.Unlock()
		stillWanted := killWanted(stillCfg)
		switch {
		case !stillRunning && !stillWanted:
			if !c.ksClean || len(fw.Blocked()) > 0 || fw.Armed() {
				if uerr := fw.Unblock(); uerr != nil {
					return uerr
				}
				c.ksClean = true
			}
			c.stopGuardLocked()
			return nil
		case !stillRunning && stillWanted:
			nextPaths, _ := c.resolveKillTargets(stillCfg)
			return c.blockFailClosedLocked(fw, nextPaths)
		default:
			// Capture still running but KS was disabled concurrently.
			if !stillWanted {
				if !c.ksClean || len(fw.Blocked()) > 0 || fw.Armed() {
					if uerr := fw.Unblock(); uerr != nil {
						return uerr
					}
					c.ksClean = true
				}
				c.stopGuardLocked()
			}
			return nil
		}
	}

	_ = fw.Disarm()
	c.ksClean = false
	return err
}

// A deliberate stop releases only the machine-wide scope. Per-app
// protection keeps its usual lifetime, including after a clean exit.
// A failed capture retains the global scope until an explicit stop.
func (c *controller) killConfigLocked() *config.Config {
	cfg := cloneCfg(c.cfg)
	if !c.globalSession && cfg != nil {
		cfg.GlobalProxy = ""
	}
	return cfg
}

// syncKill applies the kill switch for the current state: while capture runs
// with KS enabled, Windows pre-arms standby persistent hard blocks shadowed by
// process-scoped dynamic soft permits. If permit setup fails, persistent
// hard blocks stay installed.
func (c *controller) syncKill() error {
	fw := c.hooks.firewall
	if fw == nil {
		return nil
	}
	c.mu.Lock()
	cfg := c.killConfigLocked()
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
	nowCfg := c.killConfigLocked()
	sess, running := c.currentActiveLocked()
	prevMissing := append([]string(nil), c.ksMissing...)
	prevErr := c.ksErr
	c.mu.Unlock()
	// Keep the full set from the outgoing process until capture is ready.
	// Background sync must not narrow it to permanent kill-switch rules.
	if c.updateLeaving || (c.updateResume && !running) {
		return nil
	}
	prevBlocked := fw.Blocked()
	nowWanted := killWanted(nowCfg)
	c.checkFirewallStatus(nowCfg)

	if nowWanted && (!resolved || !sameKillRules(cfg, nowCfg)) {
		paths, missing = c.resolveKillTargets(nowCfg)
	}

	var err error
	switch {
	case !nowWanted:
		missing = nil
		if !c.ksClean || len(fw.Blocked()) > 0 || fw.Armed() {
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
			err = c.startGuardLocked()
		}
		guardOK := (err == nil && c.guardStop != nil) || errors.Is(err, killswitch.ErrUnsupported)
		if fn := c.beforeUnblockHook(); fn != nil {
			fn()
		}
		// Re-check capture liveness immediately before arming/unblocking: if
		// capture failed, stopped, or began shutting down during target scan /
		// guard startup, fail closed and never lift firewall rules.
		c.mu.Lock()
		stillRunning := c.captureActiveLocked(sess)
		stillCfg := c.killConfigLocked()
		c.mu.Unlock()
		stillWanted := killWanted(stillCfg)
		switch {
		case !stillRunning && !stillWanted:
			missing = nil
			if !c.ksClean || len(fw.Blocked()) > 0 || fw.Armed() {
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
		case !stillWanted:
			missing = nil
			if !c.ksClean || len(fw.Blocked()) > 0 || fw.Armed() {
				uerr := fw.Unblock()
				err = joinKillErr(err, uerr)
				if uerr == nil {
					c.ksClean = true
				}
			}
			c.stopGuardLocked()
		case guardOK && fw.SupportsPrearm():
			if !sameKillRules(nowCfg, stillCfg) {
				paths, missing = c.resolveKillTargets(stillCfg)
				if serr := c.saveTargetsLocked(paths); serr != nil {
					err = joinKillErr(err, serr)
					break
				}
			}
			err = joinKillErr(err, c.armOrFallbackLocked(fw, sess, paths))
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
	if err == nil && c.hooks.finishTransfer != nil && (!c.updateResume || running && c.ksClean) {
		if err = c.hooks.finishTransfer(); err == nil {
			c.hooks.finishTransfer = nil
		}
	}
	if running && err == nil && c.ksClean {
		c.updateResume = false
	}
	var retErr error
	c.mu.Lock()
	c.ksMissing = missing
	c.ksErr = ""
	if err != nil && !errors.Is(err, killswitch.ErrUnsupported) {
		c.ksErr = err.Error()
		retErr = err
	}
	newErr := c.ksErr
	c.mu.Unlock()
	afterBlocked := fw.Blocked()
	if !reflect.DeepEqual(prevMissing, missing) || prevErr != newErr || !reflect.DeepEqual(prevBlocked, afterBlocked) {
		c.notifyState()
	}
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
	c.ksMu.Lock()
	defer c.ksMu.Unlock()
	c.mu.Lock()
	cfg := c.killConfigLocked()
	c.mu.Unlock()
	if !killWanted(cfg) {
		return
	}
	c.ksClean = false
	// Close process-scoped dynamic soft permits first so any pre-armed standby
	// persistent hard blocks cut off traffic immediately before Block() commits
	// max-weight filters.
	_ = fw.Disarm()
	saved := loadTargets(c.ksState())
	blocked := fw.Blocked()
	targets := make([]string, 0, len(saved)+len(blocked))
	targets = append(targets, saved...)
	targets = append(targets, blocked...)
	if globalKill(cfg) || len(targets) == 0 || slices.Contains(targets, killswitch.GlobalTarget) {
		targets, _ = killTargets(cfg)
	}
	err := fw.Block(targets)
	c.mu.Lock()
	c.ksErr = ""
	if err != nil && !errors.Is(err, killswitch.ErrUnsupported) {
		c.ksErr = err.Error()
	}
	c.mu.Unlock()
	c.notifyState()
}

// blockFast installs firewall rules from the targets this process already
// knows, without scanning installed applications. WM_ENDSESSION uses it:
// Windows may kill the process within seconds, and the registry and
// shortcuts scan inside killTargets can consume the whole budget before the
// rules reach the firewall, leaving proxied applications unblocked after the
// reboot.
func (c *controller) blockFast() error {
	fw := c.hooks.firewall
	if fw == nil {
		return nil
	}
	c.mu.Lock()
	cfg := c.killConfigLocked()
	c.mu.Unlock()
	if !killWanted(cfg) {
		// Nothing is blocked when the kill switch is off, so the guard must
		// not outlive this process and trigger on the saved targets after the
		// user turned the switch off. Also clear any pre-armed standby rules.
		c.ksMu.Lock()
		if !c.updateLeaving && (!c.ksClean || len(fw.Blocked()) > 0 || fw.Armed()) {
			if fw.Unblock() == nil {
				c.ksClean = true
			}
		}
		c.stopGuardLocked()
		c.ksMu.Unlock()
		return nil
	}
	// Collect before taking ksMu so a concurrent sync running netsh commands
	// delays only the block itself, never the target collection.
	targets := c.knownKillTargets(cfg)
	if len(targets) == 0 {
		// Nothing is known yet; an empty list would block nothing at all, so
		// fall back to the full resolver even though it scans installed apps.
		targets, _ = c.resolveKillTargets(cfg)
	}
	c.ksMu.Lock()
	defer c.ksMu.Unlock()
	// Drop dynamic soft permits immediately so standby persistent hard blocks
	// enforce even if Windows terminates the process before Block() commits.
	_ = fw.Disarm()
	err := c.blockFailClosedLocked(fw, targets)
	var retErr error
	c.mu.Lock()
	c.ksErr = ""
	if err != nil && !errors.Is(err, killswitch.ErrUnsupported) {
		c.ksErr = err.Error()
		retErr = err
	}
	c.mu.Unlock()
	c.notifyState()
	return retErr
}

// knownKillTargets merges every program path this process already holds:
// targets saved for the guard, rules the firewall currently has, targets
// discovered while capturing, AutoMatches of the running session, and the
// exact or glob paths written in the config rules. Unlike killTargets it
// never scans installed applications.
func (c *controller) knownKillTargets(cfg *config.Config) []string {
	var saved, blocked []string
	if fw := c.hooks.firewall; fw != nil {
		blocked = fw.Blocked()
	}
	saved = loadTargets(c.ksState())
	c.mu.Lock()
	discovered := make([]string, 0, len(c.ksDiscovered))
	for _, p := range c.ksDiscovered {
		discovered = append(discovered, p)
	}
	sess := c.sess
	c.mu.Unlock()
	var auto []string
	if sess != nil {
		for _, am := range sess.AutoMatches() {
			if am.Action == "proxy" && am.KillSwitch && am.Proc.Path != "" {
				auto = append(auto, am.Proc.Path)
			}
		}
	}
	paths := mergeTargetPaths(saved, blocked, discovered, auto, fastKillTargets(cfg))
	// A guard file may predate a clean stop or a switch back to app rules.
	if !globalKill(cfg) {
		paths = slices.DeleteFunc(paths, func(p string) bool { return p == killswitch.GlobalTarget })
	}
	return paths
}

// fastKillTargets lists the paths named directly by kill-switch rules:
// absolute paths as written, and glob patterns expanded on disk. It never
// enumerates installed applications.
func fastKillTargets(cfg *config.Config) []string {
	if globalKill(cfg) {
		return []string{killswitch.GlobalTarget}
	}
	var out []string
	for _, r := range cfg.EffectiveRules() {
		if !r.IsEnabled() || r.Action != "proxy" || !r.RuleKillSwitch() {
			continue
		}
		raw := strings.Trim(strings.TrimSpace(r.Process), `"`)
		if !rules.IsPath(raw) {
			continue
		}
		if !strings.ContainsAny(raw, "*?") {
			out = append(out, raw)
			continue
		}
		pattern := strings.TrimPrefix(raw, `\\?\`)
		if !filepath.IsAbs(pattern) {
			continue
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for _, m := range matches {
			if !strings.HasSuffix(strings.ToLower(m), ".exe") {
				continue
			}
			if st, err := os.Stat(m); err == nil && !st.IsDir() {
				out = append(out, m)
			}
		}
	}
	return out
}

// stopBlock installs the kill switch while a session stops. A session end
// (non-zero shutdownDeadline) takes the fast path: Windows may end the
// process at any moment, and the installed-apps scan in syncKill can eat the
// budget before the rules reach the firewall.
func (c *controller) stopBlock() error {
	c.mu.Lock()
	bounded := !c.shutdownDeadline.IsZero()
	c.mu.Unlock()
	if bounded {
		return c.blockFast()
	}
	return c.syncKill()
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

func (c *controller) nowGuard() time.Time {
	if c.guardNow != nil {
		return c.guardNow()
	}
	return time.Now()
}

func (c *controller) guardRestartPolicy() (base, maxBackoff, stableAfter, window time.Duration, maxPerWindow int) {
	base = c.guardBackoffBase
	if base <= 0 {
		base = defaultGuardBackoffBase
	}
	maxBackoff = c.guardBackoffMax
	if maxBackoff <= 0 {
		maxBackoff = defaultGuardBackoffMax
	}
	stableAfter = c.guardStableAfter
	if stableAfter <= 0 {
		stableAfter = defaultGuardStableAfter
	}
	window = c.guardRateWindow
	if window <= 0 {
		window = defaultGuardRateWindow
	}
	maxPerWindow = c.guardMaxPerWindow
	if maxPerWindow <= 0 {
		maxPerWindow = defaultGuardMaxPerWindow
	}
	return
}

// startGuardLocked starts the external kill-switch guard and wires an
// unexpected-exit callback so the main process notices if the guard is killed
// while capture is active. Callers hold c.ksMu.
func (c *controller) startGuardLocked() error {
	now := c.nowGuard()
	if !c.guardNextRestart.IsZero() && now.Before(c.guardNextRestart) {
		return nil
	}
	if c.guardRestartTimer != nil {
		c.guardRestartTimer.Stop()
		c.guardRestartTimer = nil
	}

	c.guardGen++
	gen := c.guardGen
	var stop func()
	var err error
	switch {
	case c.hooks.guardWatch != nil:
		stop, err = c.hooks.guardWatch(c.ksState(), func(pid int, exitErr error) {
			c.onGuardUnexpectedExit(gen, pid, exitErr)
		})
	case c.hooks.guard != nil:
		stop, err = c.hooks.guard(c.ksState())
	default:
		err = killswitch.ErrUnsupported
	}
	if err != nil {
		return err
	}
	c.guardStop = stop
	c.guardStartedAt = now
	c.guardNextRestart = time.Time{}
	return nil
}

// onGuardUnexpectedExit handles the guard process dying while Ashgate is still
// capturing. It logs WARN killswitch.guard.died and restarts the guard with
// exponential backoff and a rolling-window cap.
func (c *controller) onGuardUnexpectedExit(gen uint64, pid int, exitErr error) {
	c.ksMu.Lock()
	defer c.ksMu.Unlock()

	if gen != c.guardGen {
		return
	}
	c.guardStop = nil

	c.mu.Lock()
	_, running := c.currentActiveLocked()
	wanted := killWanted(c.cfg)
	isClosed := c.closed
	c.mu.Unlock()
	if !running || !wanted || isClosed {
		return
	}

	now := c.nowGuard()
	base, maxBackoff, stableAfter, window, maxPerWindow := c.guardRestartPolicy()

	if !c.guardStartedAt.IsZero() && now.Sub(c.guardStartedAt) >= stableAfter {
		c.guardCrashStreak = 0
	}
	c.guardCrashStreak++

	// Prune crash timestamps outside the rolling rate-limit window.
	cutoff := now.Add(-window)
	kept := c.guardCrashTimes[:0]
	for _, ts := range c.guardCrashTimes {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	c.guardCrashTimes = append(kept, now)

	var delay time.Duration
	rateLimited := false
	if c.guardCrashStreak > 1 {
		shift := c.guardCrashStreak - 2
		if shift > 10 {
			shift = 10
		}
		delay = base << shift
		if delay > maxBackoff {
			delay = maxBackoff
		}
	}
	if len(c.guardCrashTimes) > maxPerWindow {
		rateLimited = true
		waitWin := c.guardCrashTimes[0].Add(window).Sub(now)
		if waitWin > delay {
			delay = waitWin
		}
		if delay < base {
			delay = base
		}
	}

	attrs := []any{
		"guard_pid", pid,
		"attempt", c.guardCrashStreak,
		"restart_in_ms", delay.Milliseconds(),
		"rate_limited", rateLimited,
	}
	if exitErr != nil {
		attrs = append(attrs, "err", exitErr)
	}
	logging.Warn(c.baseCtx(), "killswitch", logging.EventKillSwitchGuardDied,
		"kill switch guard exited unexpectedly; restarting", attrs...)

	if delay <= 0 {
		c.guardNextRestart = time.Time{}
		if err := c.startGuardLocked(); err != nil && !errors.Is(err, killswitch.ErrUnsupported) {
			c.guardNextRestart = now.Add(base)
			c.mu.Lock()
			c.ksErr = err.Error()
			c.mu.Unlock()
			c.notifyState()
		}
		return
	}

	c.guardNextRestart = now.Add(delay)
	if c.guardRestartTimer != nil {
		c.guardRestartTimer.Stop()
	}
	restartGen := c.guardGen
	c.guardRestartTimer = time.AfterFunc(delay, func() {
		defer logging.Recover(context.Background(), "gui.ks-guard-restart")
		c.restartGuardIfNeeded(restartGen)
	})
}

func (c *controller) restartGuardIfNeeded(gen uint64) {
	c.ksMu.Lock()
	defer c.ksMu.Unlock()

	if gen != c.guardGen || c.guardStop != nil {
		return
	}
	c.guardRestartTimer = nil

	c.mu.Lock()
	_, running := c.currentActiveLocked()
	wanted := killWanted(c.cfg)
	isClosed := c.closed
	c.mu.Unlock()
	if !running || !wanted || isClosed {
		return
	}

	c.guardNextRestart = time.Time{}
	if err := c.startGuardLocked(); err != nil && !errors.Is(err, killswitch.ErrUnsupported) {
		base, _, _, _, _ := c.guardRestartPolicy()
		c.guardNextRestart = c.nowGuard().Add(base)
		c.mu.Lock()
		c.ksErr = err.Error()
		c.mu.Unlock()
		c.notifyState()
	}
}

func (c *controller) stopGuardLocked() {
	c.guardGen++
	if c.guardRestartTimer != nil {
		c.guardRestartTimer.Stop()
		c.guardRestartTimer = nil
	}
	c.guardNextRestart = time.Time{}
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
	v.FirewallWarning = c.ksFirewallWarn
	v.FirewallNote = c.ksFirewallNote
	return v
}

// kickKill schedules a kill-switch sync. Saves come in bursts (each click
// on the Apps tab saves); one worker runs the sync once more after the
// burst instead of a full process scan per click.
func (c *controller) kickKill() {
	if c.hooks.firewall == nil {
		return
	}
	c.wakeKS()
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
			c.wakeKS()
		}
	}()
}
