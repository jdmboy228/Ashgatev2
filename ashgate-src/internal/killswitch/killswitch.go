// Package killswitch blocks proxied applications via Windows Filtering
// Platform (WFP) while Ashgate is not capturing, so they cannot reach the
// network directly.
//
// While capture runs the filters must be absent: WFP ALE layers fire when the
// application connects, before Ashgate redirects the packet via WinDivert, so
// a block filter would also stop proxied traffic.
package killswitch

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/atomicfile"
	"ashgate/internal/logging"
)

// RuleName names every WFP filter (and legacy Windows Firewall rule) Ashgate adds.
const RuleName = "Ashgate kill switch"

// ErrUnsupported is returned outside Windows.
var ErrUnsupported = errors.New("kill switch: доступен только в Windows")

// Backend applies and removes kill-switch filters in the OS network stack.
// On Windows the default implementation uses WFP (fwpuclnt.dll) in a single
// transaction; unit tests inject a fake Backend so they never touch WFP or
// Windows Firewall.
type Backend interface {
	// Sync atomically makes the installed OS block set equal to paths and
	// returns the subset of paths that were applied. On error the OS state is
	// left unchanged.
	Sync(paths []string) (applied []string, err error)
	// Clear removes every Ashgate kill-switch filter while keeping the
	// persistent sublayer/provider registered for fast re-application.
	Clear() error
	// Cleanup removes every Ashgate kill-switch filter as well as the
	// persistent sublayer and provider (used by uninstall / `ashgate cleanup`).
	Cleanup() error
	// CleanLegacy removes any legacy Windows Firewall rules ("Ashgate kill
	// switch") left behind by Ashgate <= 0.9.17.
	CleanLegacy() error
}

// Firewall manages persistent WFP block filters for proxied applications.
// The installed set is also mirrored to killswitch.json next to the config
// so UI polling and crash diagnostics can see it immediately.
type Firewall struct {
	mu      sync.Mutex
	state   string
	cur     map[string]string // lower-case path -> path
	view    atomic.Pointer[[]string]
	backend Backend
	// legacyDone is set once legacy Windows Firewall rules from <= 0.9.17 have
	// been confirmed absent or deleted in this process.
	legacyDone bool
	stats      *blockStats // only set on the one-shot guard
}

// New loads the saved state and creates a Firewall backed by the platform
// default (WFP on Windows).
func New(state string) *Firewall {
	return NewWithBackend(state, newDefaultBackend())
}

// NewWithBackend is New with a custom Backend. Unit tests use it so no test
// touches real WFP or Windows Firewall.
func NewWithBackend(state string, b Backend) *Firewall {
	if b == nil {
		b = newDefaultBackend()
	}
	f := &Firewall{state: state, cur: map[string]string{}, backend: b}
	if state != "" {
		if data, err := os.ReadFile(state); err == nil {
			var list []string
			if json.Unmarshal(data, &list) == nil {
				for _, p := range list {
					p = normalizePath(p)
					if valid(p) {
						f.cur[strings.ToLower(p)] = p
					}
				}
			}
		}
	}
	f.publishLocked()
	return f
}

func (f *Firewall) publishLocked() {
	list := f.listLocked()
	f.view.Store(&list)
}

// Blocked returns the programs currently blocked, sorted.
func (f *Firewall) Blocked() []string {
	if v := f.view.Load(); v != nil {
		return append([]string(nil), (*v)...)
	}
	return nil
}

// Block makes the blocked set equal to paths in a single atomic backend
// transaction. On the first successful Block in a process it also clears any
// legacy Windows Firewall rules left by <= 0.9.17 so an upgrade never ends up
// with duplicate blocking.
func (f *Firewall) Block(paths []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	start := time.Now()
	was := len(f.cur)
	wantMap := make(map[string]string, len(paths))
	for _, p := range paths {
		p = normalizePath(p)
		if valid(p) {
			wantMap[strings.ToLower(p)] = p
		}
	}
	wantList := make([]string, 0, len(wantMap))
	for _, p := range wantMap {
		wantList = append(wantList, p)
	}
	sort.Strings(wantList)

	if f.stats != nil {
		f.stats.prepare = time.Since(start)
	}
	applied, err := f.backend.Sync(wantList)
	if err != nil {
		if !errors.Is(err, ErrUnsupported) {
			logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError,
				"kill switch WFP sync failed", "operation", "killswitch.block", "err", err)
		}
		return err
	}

	next := make(map[string]string, len(applied))
	for _, p := range applied {
		p = normalizePath(p)
		if valid(p) {
			next[strings.ToLower(p)] = p
		}
	}
	f.cur = next

	start = time.Now()
	saveErr := f.saveLocked()
	if f.stats != nil {
		f.stats.save = time.Since(start)
	}
	if saveErr != nil {
		logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError,
			"kill switch state write failed", "operation", "killswitch.block", "err", saveErr)
	}

	// Clean any legacy Windows Firewall rules from <= 0.9.17 once, even on
	// normal startup when capture is stopped, so upgrading never leaves double
	// blocking in place. A failure here is logged but does not fail Block:
	// WFP protection is already active.
	if !f.legacyDone {
		start = time.Now()
		lerr := f.backend.CleanLegacy()
		if f.stats != nil {
			f.stats.legacy = time.Since(start)
		}
		if lerr != nil {
			logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError,
				"kill switch legacy firewall cleanup failed", "operation", "killswitch.clean_legacy", "err", lerr)
		} else {
			f.legacyDone = true
		}
	}

	now := len(f.cur)
	logging.Info(context.Background(), "killswitch", logging.EventKillSwitchSync,
		"kill switch rules synchronised", "programs", now)
	switch {
	case now > 0 && was == 0:
		logging.Info(context.Background(), "killswitch", logging.EventKillSwitchEnable,
			"kill switch enabled", "programs", now)
	case now == 0 && was > 0:
		logging.Info(context.Background(), "killswitch", logging.EventKillSwitchDisable,
			"kill switch disabled", "programs", was)
	}
	return saveErr
}

// Unblock removes every Ashgate kill-switch filter and any legacy Windows
// Firewall rules left by older versions.
func (f *Firewall) Unblock() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.backend.Clear(); err != nil {
		if !errors.Is(err, ErrUnsupported) {
			logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError,
				"kill switch WFP clear failed", "operation", "killswitch.unblock", "err", err)
		}
		return err
	}
	if !f.legacyDone {
		if err := f.backend.CleanLegacy(); err != nil {
			logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError,
				"kill switch legacy firewall cleanup failed", "operation", "killswitch.unblock", "err", err)
			return err
		}
		f.legacyDone = true
	}

	clear(f.cur)
	if saveErr := f.saveLocked(); saveErr != nil {
		logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError,
			"kill switch state write failed", "operation", "killswitch.unblock", "err", saveErr)
		return saveErr
	}
	logging.Info(context.Background(), "killswitch", logging.EventKillSwitchDisable, "kill switch disabled")
	return nil
}

// Cleanup removes every Ashgate WFP filter, sublayer, and provider as well as
// any legacy Windows Firewall rules. It works even when config.json and
// killswitch.json do not exist, making `ashgate cleanup` a reliable emergency
// recovery command and clean uninstaller hook.
func (f *Firewall) Cleanup() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	err := f.backend.Cleanup()
	if errors.Is(err, ErrUnsupported) {
		return err
	}
	lerr := f.backend.CleanLegacy()
	if joined := errors.Join(err, lerr); joined != nil {
		logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError,
			"kill switch cleanup failed", "operation", "killswitch.cleanup", "err", joined)
		return joined
	}

	f.legacyDone = true
	clear(f.cur)
	f.publishLocked()
	if f.state != "" {
		if rerr := os.Remove(f.state); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}
	}
	logging.Info(context.Background(), "killswitch", logging.EventKillSwitchDisable, "kill switch cleaned up")
	return nil
}

func (f *Firewall) listLocked() []string {
	out := make([]string, 0, len(f.cur))
	for _, p := range f.cur {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (f *Firewall) saveLocked() error {
	f.publishLocked()
	if f.state == "" {
		return nil
	}
	data, _ := json.Marshal(f.listLocked())
	if err := os.MkdirAll(filepath.Dir(f.state), 0o755); err != nil {
		return err
	}
	if f.stats != nil {
		return atomicfile.WriteWithRetries(f.state, data, &f.stats.renameRetries)
	}
	return atomicfile.Write(f.state, data)
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return filepath.FromSlash(filepath.Clean(p))
}

// valid accepts absolute Windows paths to an .exe with backslash separators.
func valid(p string) bool {
	low := strings.ToLower(p)
	return strings.HasSuffix(low, ".exe") && len(p) > 3 && p[1] == ':' && p[2] == '\\' &&
		!strings.ContainsAny(p, "\"\r\n/")
}
