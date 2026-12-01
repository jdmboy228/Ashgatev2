// Package killswitch blocks proxied applications in Windows Firewall while
// Ashgate is not capturing, so they cannot reach the network directly.
//
// While capture runs the rules must be absent: Windows checks the firewall
// when the application connects, before Ashgate redirects the packet, so a
// block rule would also stop proxied traffic.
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

	"ashgate/internal/atomicfile"
	"ashgate/internal/logging"
)

// RuleName names every firewall rule Ashgate adds.
const RuleName = "Ashgate kill switch"

// ErrUnsupported is returned outside Windows.
var ErrUnsupported = errors.New("kill switch: доступен только в Windows")

// Firewall keeps one inbound and one outbound block rule per program. The
// installed set is saved next to the config so a later run can remove
// exactly those rules, even after a crash.
type Firewall struct {
	mu    sync.Mutex
	state string
	cur   map[string]string // lower-case path -> path
	// view is a copy of cur for Blocked, which the window polls; it must
	// not wait for netsh commands running under mu.
	view atomic.Pointer[[]string]
	// run executes one netsh command line (without "netsh").
	run func(cmdline string) error
	// verified is whether cur was confirmed against the rules that really
	// exist in Windows Firewall. A crash, a reboot, or a firewall reset can
	// leave the state file ahead of the firewall; Block re-verifies once and
	// rebuilds the whole set instead of trusting a stale record.
	verified bool
}

// New loads the saved state. state is the JSON file that records the
// installed rules.
func New(state string) *Firewall {
	f := &Firewall{state: state, cur: map[string]string{}, run: runNetsh}
	if data, err := os.ReadFile(state); err == nil {
		var list []string
		if json.Unmarshal(data, &list) == nil {
			for _, p := range list {
				// The file is outside this process's control; a quote in
				// a path would inject arguments into the netsh command line.
				p = normalizePath(p)
				if valid(p) {
					f.cur[strings.ToLower(p)] = p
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

// Block makes the blocked set equal to paths. New rules are added before
// stale ones are removed, so there is no moment without protection.
func (f *Firewall) Block(paths []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.verifyLocked()
	was := len(f.cur)
	want := map[string]string{}
	for _, p := range paths {
		p = normalizePath(p)
		if valid(p) {
			want[strings.ToLower(p)] = p
		}
	}
	var errs []error
	for k, p := range want {
		if _, ok := f.cur[k]; ok {
			continue
		}
		if err := f.add(p); err != nil {
			errs = append(errs, err)
			continue
		}
		f.cur[k] = p
	}
	for k, p := range f.cur {
		if _, ok := want[k]; ok {
			continue
		}
		if err := f.del(p); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(f.cur, k)
	}
	if err := f.saveLocked(); err != nil {
		errs = append(errs, err)
	}
	err := errors.Join(errs...)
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
	if err != nil {
		logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError,
			"kill switch firewall command failed", "operation", "killswitch.block", "err", err)
	}
	return err
}

// verifyLocked confirms once per process that the rules the state file
// records still exist in Windows Firewall. Without it, Block would trust cur
// and skip re-adding paths whose rules vanished with a crash, a reboot, or a
// firewall reset, leaving proxied programs unblocked.
//
// A third-party failure (access denied, service stopped) leaves verified
// false so the check runs again on the next Block rather than clearing rules
// that may still be in place. Callers hold f.mu.
func (f *Firewall) verifyLocked() {
	if f.verified {
		return
	}
	if len(f.cur) == 0 {
		f.verified = true
		return
	}
	err := f.run(`advfirewall firewall show rule name="` + RuleName + `"`)
	switch {
	case err == nil:
		f.verified = true
	case isNoRulesError(err):
		// The firewall has none of the remembered rules: forget cur so the
		// Block loop below adds every wanted path again.
		clear(f.cur)
		f.verified = true
	case errors.Is(err, ErrUnsupported):
		f.verified = true
	}
}

// Unblock removes every Ashgate kill-switch rule.
func (f *Firewall) Unblock() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Deleting by name also removes rules a lost state file forgot.
	err := f.run(`advfirewall firewall delete rule name="` + RuleName + `"`)
	if err != nil && !errors.Is(err, ErrUnsupported) && !f.noRules(err, "") {
		logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError,
			"kill switch firewall command failed", "operation", "killswitch.unblock", "err", err)
		return err
	}
	if errors.Is(err, ErrUnsupported) {
		return err
	}
	clear(f.cur)
	f.verified = true
	saveErr := f.saveLocked()
	if saveErr != nil {
		logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError,
			"kill switch state write failed", "operation", "killswitch.unblock", "err", saveErr)
		return saveErr
	}
	logging.Info(context.Background(), "killswitch", logging.EventKillSwitchDisable, "kill switch disabled")
	return nil
}

// noRules reports whether a failed delete means no matching firewall rule
// exists (locale-independent fallback via `show rule` when the text is not a
// known English/Russian message).
func (f *Firewall) noRules(err error, program string) bool {
	if err == nil {
		return false
	}
	if isNoRulesError(err) {
		return true
	}
	show := `advfirewall firewall show rule name="` + RuleName + `"`
	if program != "" {
		show += ` program="` + program + `"`
	}
	if serr := f.run(show); serr != nil && !errors.Is(serr, ErrUnsupported) {
		return true
	}
	return false
}

// isNoRulesError reports netsh's response when no firewall rules exist with
// RuleName: the desired end state is already reached.
func isNoRulesError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no rules match") ||
		strings.Contains(msg, "нет правил, соответствующих") ||
		strings.Contains(msg, "правила не найдены")
}

func (f *Firewall) add(path string) error {
	for _, dir := range []string{"out", "in"} {
		line := `advfirewall firewall add rule name="` + RuleName + `" dir=` + dir +
			` action=block enable=yes profile=any program="` + path + `"`
		if err := f.run(line); err != nil {
			_ = f.del(path)
			return err
		}
	}
	return nil
}

func (f *Firewall) del(path string) error {
	err := f.run(`advfirewall firewall delete rule name="` + RuleName + `" program="` + path + `"`)
	if err != nil && !f.noRules(err, path) {
		return err
	}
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
// A quote would break the netsh command line, and Windows paths cannot contain
// one.
func valid(p string) bool {
	low := strings.ToLower(p)
	return strings.HasSuffix(low, ".exe") && len(p) > 3 && p[1] == ':' && p[2] == '\\' &&
		!strings.ContainsAny(p, "\"\r\n/")
}

// NewWithRunner is New with a custom netsh runner. Tests use it.
func NewWithRunner(state string, run func(cmdline string) error) *Firewall {
	f := New(state)
	f.run = run
	return f
}
