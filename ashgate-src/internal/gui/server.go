package gui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	rpprof "runtime/pprof"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/engine"
	"ashgate/internal/killswitch"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/probe"
	"ashgate/internal/process"
	"ashgate/internal/rubypass"
	"ashgate/internal/rules"
	rt "ashgate/internal/runtime"
	"ashgate/internal/update"
	"ashgate/internal/version"
	"ashgate/internal/vless"
)

// hooks are filled by the Windows host. Nil hooks degrade to a clear error.
type hooks struct {
	finishTransfer func() error // consumed by the first successful kill-switch sync
	resumeUpdate   bool
	admin          bool
	window         func(op string)
	browse         func() (string, error)
	autostart      func() (bool, error)
	setAutostart   func(on bool) error
	// firewall and guard implement the kill switch; nil disables its
	// WFP/firewall part (the engine still never sends proxied apps direct).
	firewall   *killswitch.Firewall
	guard      func(state string) (stop func(), err error)
	guardWatch func(state string, onUnexpectedExit func(pid int, err error)) (stop func(), err error)
	// firewallStatus reports whether Windows BFE can enforce WFP kill-switch
	// filters; nil skips the check.
	firewallStatus func() killswitch.FirewallStatus
	// visible reports whether the window is on screen; nil means always.
	visible func() bool
	// saveZip asks the user where to save the diagnostic ZIP and returns the
	// chosen path ("" when cancelled). Nil means no save dialog is available.
	saveZip func(defaultName string) (string, error)
}

// ExportLogsFunc builds a diagnostic ZIP at destPath (or chooses a default
// path if destPath is empty) and returns the final zip path. Wired by
// internal/app so internal/gui stays independent of internal/diag.
var ExportLogsFunc func(ctx context.Context, configPath, destPath string) (string, error)

// opIDHeader carries the frontend operation id on API calls. It is matched
// with the op_id written to the structured log so one user action and the Go
// work it caused read as one operation.
const opIDHeader = "X-Ashgate-Op-ID"

// sanitizeOpID keeps at most 32 characters of [A-Za-z0-9_-] from s. The
// header is untrusted input that ends up in every log record of the call.
func sanitizeOpID(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 32; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

type controller struct {
	mu       sync.Mutex
	path     string
	cfg      *config.Config
	logs     *logbuf.Buffer
	sess     *rt.Session
	checks   map[string]probe.Report
	probing  map[string]*config.Proxy
	bridges  *vless.Manager
	bridgeSt map[string]vless.Status
	errText  string
	notice   string
	auto     bool
	autoAt   time.Time
	hooks    hooks
	// token authenticates API calls from the WebView window, so web pages and
	// other local programs cannot drive this elevated process. testToken is a
	// separate scoped token written to test-api.json when AllowLocalTests is
	// enabled; it cannot reveal secrets, generate QR codes, or disable Kill Switch.
	token     string
	testToken string
	// startSession starts capture; tests replace it. Nil means
	// runtime.StartWith.
	startSession func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error)
	// applySession applies config to a running session; tests replace it.
	// Nil means (*rt.Session).Apply.
	applySession func(*rt.Session, *config.Config) error
	// detectCompat runs the compatibility scan; tests replace it. Nil means
	// process.DetectCompat.
	detectCompat func() process.CompatReport
	// autoBusy is set while a background autostart read runs.
	autoBusy bool
	// alive says, per rule key, whether the rule's app is running; see alive.go.
	alive     map[string]bool
	aliveAt   time.Time
	aliveBusy bool
	// aliveSince is when each rule's app became continuously alive, used to
	// tell a rule that is merely starting from one that runs but is silent.
	aliveSince map[string]time.Time
	// liveMembers are the processes each rule caught without naming them;
	// liveProcs is the last process snapshot; liveRuleProcs is every process
	// each rule caught, for companion scoring. Guarded by mu.
	liveMembers   map[string][]liveMember
	liveProcs     []rules.Process
	liveRuleProcs map[string][]rules.Process
	// inspector reads process metadata for companion scoring.
	inspector metaInspector
	// hintsCache is the last background rule-hint scan; see companions.go.
	hintsCache map[string]ruleHintView
	hintsAt    time.Time
	hintsBusy  bool
	hintsGen   uint64
	// startMu serializes start, stop, and shutdown.
	startMu sync.Mutex
	// shutdownDeadline bounds every wait of one shutdown; zero means the
	// normal per-wait limits apply. Set by shutdownWithin, read under mu.
	shutdownDeadline time.Time
	// sessWg tracks session watcher goroutines launched by start.
	sessWg sync.WaitGroup

	// Kill switch: ksMu serialises firewall changes; stopping is set while
	// a Stop is in progress so a sync does not lift the block early;
	// closed prevents new sessions from starting during shutdown.
	ksMu          sync.Mutex
	stopping      bool
	globalSession bool
	closed        bool
	guardStop     func()
	// Guard watchdog & rate-limited restart state (guarded by ksMu).
	guardGen          uint64
	guardStartedAt    time.Time
	guardCrashStreak  int
	guardCrashTimes   []time.Time
	guardNextRestart  time.Time
	guardRestartTimer *time.Timer
	// Optional test overrides for guard restart timing (0 = production defaults).
	guardBackoffBase  time.Duration
	guardBackoffMax   time.Duration
	guardStableAfter  time.Duration
	guardRateWindow   time.Duration
	guardMaxPerWindow int
	guardNow          func() time.Time
	ksMissing         []string
	ksErr             string
	// ksFirewallWarn is shown as a yellow warning when Windows Firewall is
	// confirmed disabled; ksFirewallNote is a neutral grey note when status
	// could not be queried (e.g. access denied). ksLastFWWarn and ksLastFWWarnAt
	// debounce the log record so the 15-second sync loop does not spam the log.
	// Guarded by mu.
	ksFirewallWarn string
	ksFirewallNote string
	ksLastFWWarn   string
	ksLastFWWarnAt time.Time
	// ksPending/ksRunning coalesce kill-switch syncs requested by saves.
	ksPending bool
	ksRunning bool
	// ksSaved is the target list last written for the guard; ksClean marks
	// that Ashgate's firewall rules were confirmed absent since the last
	// block. Guarded by ksMu.
	ksSaved string
	ksClean bool
	// ksDiscovered holds executable paths discovered at runtime while capture
	// is active, flushed to killswitch-targets.json after ksDebounce.
	// Guarded by mu.
	ksDiscovered map[string]string
	ksDebounce   time.Duration
	ksFlushTimer *time.Timer
	ksFlushGen   uint64
	ksStopSynced *rt.Session
	// Test hooks for kill-switch sync races (nil in production).
	ksTargets       func(*config.Config) (paths, missing []string)
	ksBeforeUnblock func()

	// updateURL is the download page from the last update check that found
	// a newer version. /api/update/open opens only this link, never one the
	// page sends.
	updateURL                   string
	updateJob                   update.Job
	updateLeaving, updateResume bool // guarded by ksMu

	// Subscriptions at run time (see subs.go). saveMu serialises
	// read-modify-write of the config file between the window and
	// background updates. applyMu serialises bridge and session config
	// updates so older snapshots cannot overwrite newer ones. done stops
	// subsLoop.
	subs         map[string]*subGroup
	subFetching  bool
	subFetchName string
	saveMu       sync.Mutex
	updateFrozen bool // guarded by saveMu, stays set through successful handoff
	applyMu      sync.Mutex
	done         chan struct{}
	doneOnce     sync.Once
	// loopDone is closed when subsLoop has returned.
	loopDone chan struct{}
	subWake  chan struct{}
	ksWake   chan struct{}
	subTicks atomic.Int64
	ksTicks  atomic.Int64
	cfgGen   uint64
	cfgCache *cfgCache
	// fo is for tests of the failover loop; see foHooks.
	fo foHooks

	// Per-rule speed sampling; see ruleStatsLocked.
	statPrev  map[string]engine.RuleStat
	statAt    time.Time
	statRates map[string][2]int64
	statSess  *rt.Session

	// Fallback RU protection stats when capture is stopped (for example
	// standalone published socksPort traffic). Guarded by mu.
	ruFallback ruFallbackStats
	ruRL       *logging.RateLimiter

	// ctx ends with shutdown; background work derives its contexts from it.
	ctx    context.Context
	cancel context.CancelFunc

	// Local test discovery file (%ProgramData%\Ashgate\test-api.json) and
	// test-token rule ownership registry (test-rule-ownership.json).
	testAPIMu     sync.Mutex
	testAPIURL    string
	testAPIPath   string
	testAPIActive bool
	testRules     map[string]testRuleOwnership

	// SSE push hub, window visibility, and throttled tray notifications.
	hub             *eventHub
	hidden          atomic.Bool
	sseSessOverride func() sseSession
	trayMu          sync.Mutex
	trayNotifyFn    func()
	trayLastAt      time.Time
	trayPending     bool
	trayTimer       *time.Timer
}

// baseCtx is the controller's context; controllers built without one (in
// tests) use Background.
func (c *controller) baseCtx() context.Context {
	if c.ctx != nil {
		return c.ctx
	}
	return context.Background()
}

// tokenHeader carries controller.token on every API request.
const tokenHeader = "X-Ashgate-Token"

func newToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

func newController(path string, cfg *config.Config, logs *logbuf.Buffer, h hooks) *controller {
	if cfg == nil {
		cfg = config.Default()
	}
	vless.PortOwner = process.TCPOwner
	ctx, cancel := context.WithCancel(context.Background())
	c := &controller{
		updateResume: h.resumeUpdate,
		ctx:          ctx, cancel: cancel,
		path: path, cfg: cfg, logs: logs, checks: map[string]probe.Report{},
		bridges: vless.NewManager(), bridgeSt: map[string]vless.Status{}, hooks: h,
		token: newToken(), testToken: newToken(), done: make(chan struct{}), loopDone: make(chan struct{}),
		subWake:    make(chan struct{}, 1),
		ksWake:     make(chan struct{}, 1),
		inspector:  process.NewInspector(),
		ksDebounce: defaultKSDebounce,
		ruRL:       logging.NewRateLimiter(30*time.Second, 256),
	}
	logging.RegisterRuntimeSecret(c.token)
	logging.RegisterRuntimeSecret(c.testToken)
	c.testRules = loadTestRuleOwnership(c.baseCtx(), c.testRuleOwnershipPath(), cfg)
	c.hub = newEventHub(c)
	if logs != nil {
		logs.SetOnChange(func(_ uint64, cleared bool) {
			c.hub.onLogChange(cleared)
		})
	}
	c.syncSubsLocked(cfg, time.Now())
	_ = c.syncBridges(c.runtimeCfg())
	go c.subsLoop()
	if h.firewall != nil {
		if c.hooks.guard == nil {
			c.hooks.guard = func(string) (func(), error) { return nil, killswitch.ErrUnsupported }
		}
		go c.ksLoop()
	}
	return c
}

func (c *controller) setNotice(text string) {
	if c == nil || text == "" {
		return
	}
	c.mu.Lock()
	c.notice = text
	c.mu.Unlock()
	c.notifyState()
}

func (c *controller) notifyState() {
	if c != nil && c.hub != nil {
		c.hub.wakeState()
	}
}

func (c *controller) notifyAlive() {
	if c != nil && c.hub != nil {
		c.hub.wakeAliveEval()
	}
}

func (c *controller) isHidden() bool {
	if c == nil {
		return false
	}
	if c.hooks.visible != nil {
		return !c.hooks.visible()
	}
	return c.hidden.Load()
}

func (c *controller) setWindowVisible(visible bool) {
	if c == nil {
		return
	}
	wantHidden := !visible
	if c.hidden.Swap(wantHidden) == wantHidden {
		return
	}
	if c.hub != nil {
		c.hub.wakeVisibility()
	}
	c.notifyState()
}

func (c *controller) activeSSESession() sseSession {
	if c == nil {
		return nil
	}
	if c.sseSessOverride != nil {
		return c.sseSessOverride()
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return nil
	}
	return sess
}

const trayMinInterval = 500 * time.Millisecond

func (c *controller) setTrayNotify(fn func()) {
	if c == nil {
		return
	}
	c.trayMu.Lock()
	c.trayNotifyFn = fn
	c.trayMu.Unlock()
}

func (c *controller) stopTrayTimer() {
	if c == nil {
		return
	}
	c.trayMu.Lock()
	c.trayPending = false
	if c.trayTimer != nil {
		c.trayTimer.Stop()
		c.trayTimer = nil
	}
	c.trayMu.Unlock()
}

func (c *controller) notifyTrayNow() {
	if c == nil {
		return
	}
	c.trayMu.Lock()
	if c.trayTimer != nil {
		c.trayTimer.Stop()
		c.trayTimer = nil
	}
	c.trayPending = false
	c.trayLastAt = time.Now()
	fn := c.trayNotifyFn
	c.trayMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (c *controller) notifyTray() {
	if c == nil {
		return
	}
	c.trayMu.Lock()
	fn := c.trayNotifyFn
	if fn == nil {
		c.trayMu.Unlock()
		return
	}
	elapsed := time.Since(c.trayLastAt)
	if elapsed >= trayMinInterval {
		if c.trayTimer != nil {
			c.trayTimer.Stop()
			c.trayTimer = nil
		}
		c.trayPending = false
		c.trayLastAt = time.Now()
		c.trayMu.Unlock()
		fn()
		return
	}
	if !c.trayPending {
		c.trayPending = true
		wait := trayMinInterval - elapsed
		c.trayTimer = time.AfterFunc(wait, func() {
			c.trayMu.Lock()
			if !c.trayPending {
				c.trayMu.Unlock()
				return
			}
			c.trayPending = false
			c.trayTimer = nil
			c.trayLastAt = time.Now()
			fn := c.trayNotifyFn
			c.trayMu.Unlock()
			c.mu.Lock()
			closed := c.closed
			c.mu.Unlock()
			if !closed && fn != nil {
				fn()
			}
		})
	}
	c.trayMu.Unlock()
}

// shutdown prevents any new capture session from starting, stops an active
// capture session, stops background loops, and closes published VLESS bridges.
func (c *controller) shutdown() {
	c.shutdownUntil(time.Time{})
}

// shutdownUntil is the one implementation of shutdown. A zero deadline waits
// for startMu without a limit, as a normal exit may. A non-zero deadline is
// used by shutdownWithin: taking startMu then must not outlast it, or a
// shutdown on the UI thread could hang behind an in-flight start or stop until
// Windows kills the process.
func (c *controller) shutdownUntil(deadline time.Time) {
	if c == nil {
		return
	}
	c.updateJob.Cancel()
	// Mark closed before taking startMu so an in-flight startSession sees it
	// as soon as it returns and never lifts the kill switch.
	c.mu.Lock()
	c.closed = true
	c.stopKillFlushLocked()
	c.mu.Unlock()
	c.stopTrayTimer()
	c.syncTestAPI(context.Background(), "exit")
	if deadline.IsZero() {
		c.startMu.Lock()
	} else if !lockUntil(&c.startMu, deadline) {
		// An in-flight start or stop still holds startMu past the budget.
		// Leave its session and bridges alone rather than racing it, but the
		// firewall rules must still reach Windows before it restarts the
		// process, or proxied applications would reconnect directly after the
		// reboot. Block from the targets already known, without the slow
		// installed-apps scan the start or stop may be running.
		_ = c.blockFast()
		if c.hub != nil {
			c.hub.Close()
		}
		return
	}
	_ = c.stopLocked()
	c.startMu.Unlock()
	// Bound the watcher wait to match stopLocked's session stop limit (or the
	// shutdownWithin budget) so wmQuitDone is always posted even if driver
	// teardown stalls.
	wgDone := make(chan struct{})
	go func() {
		defer logging.Recover(c.baseCtx(), "gui.shutdown-wait")
		c.sessWg.Wait()
		close(wgDone)
	}()
	select {
	case <-wgDone:
	case <-time.After(c.waitLimit(8 * time.Second)):
	}
	if c.done != nil {
		c.doneOnce.Do(func() { close(c.done) })
	}
	if c.hooks.firewall != nil {
		c.ksMu.Lock()
		_ = c.hooks.firewall.Disarm()
		c.ksMu.Unlock()
	}
	if c.hub != nil {
		c.hub.Close()
	}
	if c.cancel != nil {
		c.cancel()
	}
	if c.bridges != nil {
		c.bridges.Close()
	}
}

// shutdownWithin stops the controller like shutdown, but bounds all of its
// waits by limit together. WM_ENDSESSION uses it: Windows gives the process
// only a few seconds before it is killed, so a slow driver teardown must not
// turn the last app.stop record into a missing one.
func (c *controller) shutdownWithin(limit time.Duration) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.shutdownDeadline.IsZero() {
		c.shutdownDeadline = time.Now().Add(limit)
	}
	deadline := c.shutdownDeadline
	c.mu.Unlock()
	c.shutdownUntil(deadline)
}

// lockUntil acquires mu before deadline, polling so a shutdown on the UI
// thread can never wait forever behind an in-flight start or stop. It reports
// false when the deadline passes first.
func lockUntil(mu *sync.Mutex, deadline time.Time) bool {
	for {
		if mu.TryLock() {
			return true
		}
		left := time.Until(deadline)
		if left <= 0 {
			return false
		}
		pause := 10 * time.Millisecond
		if left < pause {
			pause = left
		}
		time.Sleep(pause)
	}
}

// waitLimit caps one shutdown wait by the deadline set by shutdownWithin.
// Without a deadline it returns fallback unchanged; once the deadline has
// passed it returns 0, so the wait ends at once.
func (c *controller) waitLimit(fallback time.Duration) time.Duration {
	c.mu.Lock()
	deadline := c.shutdownDeadline
	c.mu.Unlock()
	if deadline.IsZero() {
		return fallback
	}
	left := time.Until(deadline)
	if left <= 0 {
		return 0
	}
	if left < fallback {
		return left
	}
	return fallback
}

func (c *controller) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			auth := c.authLevel(r)
			if auth == authNone {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if auth == authTest && !testTokenAllowed(r.Method, r.URL.Path) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if r.Method == http.MethodPost && !jsonRequest(r) {
				http.Error(w, "content type", http.StatusUnsupportedMediaType)
				return
			}
			c.apiWithAuth(w, r, auth)
			return
		}
		static().ServeHTTP(w, r)
	})
}

type apiAuth int

const (
	authNone apiAuth = iota
	authUI
	authTest
)

var errForbidden = errors.New("forbidden")

// authorized accepts requests addressed to the loopback listener that carry
// a valid window or scoped local-test token.
func (c *controller) authorized(r *http.Request) bool {
	return c.authLevel(r) != authNone
}

// authLevel authenticates requests addressed to the loopback listener and
// returns whether the caller presented the window token (authUI), the scoped
// local-test token while AllowLocalTests is enabled (authTest), or neither
// (authNone). The Host check stops DNS-rebinding pages; the Origin check stops
// cross-site requests. Image tags cannot send headers, so only the icon may
// carry the window token as the "t" query parameter.
func (c *controller) authLevel(r *http.Request) apiAuth {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	switch strings.Trim(host, "[]") {
	case "127.0.0.1", "::1", "localhost":
	default:
		return authNone
	}
	if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
		return authNone
	}
	headerTok := r.Header.Get(tokenHeader)
	got := headerTok
	if got == "" && r.Method == http.MethodGet && r.URL.Path == "/api/icon" {
		got = r.URL.Query().Get("t")
	}
	if c.token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(c.token)) == 1 {
		return authUI
	}
	if c.testToken != "" && subtle.ConstantTimeCompare([]byte(headerTok), []byte(c.testToken)) == 1 {
		c.mu.Lock()
		allow := c.cfg != nil && c.cfg.AllowLocalTests
		c.mu.Unlock()
		if allow {
			return authTest
		}
	}
	return authNone
}

// jsonRequest tells whether a POST says its body is JSON. A form or a
// no-cors fetch from a web page cannot send that type without a preflight.
func jsonRequest(r *http.Request) bool {
	t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && t == "application/json"
}

func (c *controller) api(w http.ResponseWriter, r *http.Request) {
	c.apiWithAuth(w, r, authUI)
}

func (c *controller) apiWithAuth(w http.ResponseWriter, r *http.Request, auth apiAuth) {
	w.Header().Set("Cache-Control", "no-store")
	// Correlate this request with the user action that produced it. A
	// mutating request without an id still gets one, so its Go operation can
	// be found in the log even when the frontend did not send one.
	opID := sanitizeOpID(r.Header.Get(opIDHeader))
	if opID == "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		opID = logging.NewID()
	}
	if opID != "" {
		r = r.WithContext(logging.WithOpID(r.Context(), opID))
	}
	switch r.URL.Path {
	case "/api/state":
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		// The window polls several times a second. When it already has the
		// newest log generation, skip re-sending up to 300 events.
		since, _ := strconv.ParseUint(r.URL.Query().Get("gen"), 10, 64)
		if r.URL.Query().Get("auto") == "1" {
			// The Settings page opened: read the autostart task again.
			c.askAuto()
		}
		view := r.URL.Query().Get("view")
		wantAlive := view == "" || view == "rules"
		writeJSON(w, http.StatusOK, c.snapshotFor(since, wantAlive))
	case "/api/events":
		c.serveEvents(w, r)
	case "/api/events/view":
		c.handleEventsView(w, r)
	case "/api/start":
		c.post(w, r, func() (any, error) {
			if err := c.start(); err != nil {
				logging.Error(r.Context(), "tunnel", logging.EventTunnelSessionStart, "capture failed to start", err)
				return nil, err
			}
			logging.Info(r.Context(), "tunnel", logging.EventTunnelSessionStart, "capture started")
			return nil, nil
		})
	case "/api/stop":
		c.post(w, r, func() (any, error) {
			if err := c.stop(); err != nil {
				logging.Error(r.Context(), "tunnel", logging.EventTunnelSessionStop, "capture failed to stop", err)
				return nil, err
			}
			logging.Info(r.Context(), "tunnel", logging.EventTunnelSessionStop, "capture stopped")
			return nil, nil
		})
	case "/api/config":
		c.post(w, r, func() (any, error) {
			var body struct {
				Config         config.Config     `json:"config"`
				Autostart      *bool             `json:"autostart"`
				RenamedProxies map[string]string `json:"renamedProxies,omitempty"`
			}
			if err := readJSON(r, &body); err != nil {
				return nil, err
			}
			if auth == authTest && (body.Autostart != nil || len(body.RenamedProxies) > 0) {
				return nil, errForbidden
			}
			ctx, op := logging.StartOp(r.Context(), "config", "config.save", "saving config")
			err := c.replaceConfigCtx(ctx, &body.Config, body.RenamedProxies, auth == authTest)
			var warn *applyWarning
			endErr := err
			if err != nil && errors.As(err, &warn) {
				endErr = nil // a warning still means the config was saved
			}
			if endErr != nil {
				op.End(endErr)
				return nil, endErr
			}
			if body.Autostart != nil {
				if aerr := c.applyAutostart(*body.Autostart); aerr != nil {
					op.End(aerr)
					return nil, aerr
				}
			}
			op.End(nil)
			return savedAnswer(err)
		})
	case "/api/test/rules/rollback":
		c.handleTestRulesRollback(w, r)
	case "/api/vless/parse":
		c.post(w, r, func() (any, error) {
			var body struct {
				Link string `json:"link"`
			}
			if err := readJSON(r, &body); err != nil {
				return nil, err
			}
			parsed, err := vless.ParseLink(body.Link)
			if err != nil {
				return nil, err
			}
			return parsed, nil
		})
	case "/api/proxy/secret":
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		c.revealProxySecret(w, r)
	case "/api/proxy/qr":
		c.post(w, r, func() (any, error) {
			var body struct {
				Name string `json:"name"`
				Mode string `json:"mode,omitempty"`
			}
			if err := readJSON(r, &body); err != nil {
				return nil, err
			}
			return c.proxyQR(body.Name, body.Mode)
		})
	case "/api/probe":
		c.post(w, r, func() (any, error) {
			var body struct {
				Auto  bool          `json:"auto"`
				Name  string        `json:"name"`
				Proxy *config.Proxy `json:"proxy"`
			}
			if err := readJSON(r, &body); err != nil {
				return nil, err
			}
			if body.Auto && c.isHidden() {
				return map[string]bool{"deferred": true}, nil
			}
			start := time.Now()
			var rep probe.Report
			if body.Proxy != nil {
				// A draft from the proxy dialog: checked as typed, never
				// stored, so the saved proxy keeps its own result.
				draft := *body.Proxy
				if auth == authUI {
					c.restoreDraftProxySecrets(&draft, body.Name)
				}
				p, err := draftForProbe(draft)
				if err != nil {
					logging.Error(r.Context(), "probe", logging.EventFailoverProbeEnd, "probe failed", err)
					return nil, err
				}
				rep = probeCheck(r.Context(), p)
			} else {
				p, err := c.proxyForProbe(body.Name)
				if err != nil {
					logging.Error(r.Context(), "probe", logging.EventFailoverProbeEnd, "probe failed", err)
					return nil, err
				}
				rep, _ = c.probeOneCtx(r.Context(), p)
			}
			logging.Info(r.Context(), "probe", logging.EventFailoverProbeEnd, "probe finished",
				"duration_ms", time.Since(start).Milliseconds(), "ok", rep.OK)
			return rep, nil
		})
	case "/api/probe-all":
		c.post(w, r, func() (any, error) {
			ctx, op := logging.StartOp(r.Context(), "probe", "failover.probe", "probing all proxies")
			c.mu.Lock()
			list := c.materializeLocked(cloneCfg(c.cfg)).Proxies
			// Register the whole batch before a newer single check can start.
			for i := range list {
				c.beginProbeLocked(&list[i])
			}
			c.mu.Unlock()
			out := map[string]probe.Report{}
			var mu sync.Mutex
			var wg sync.WaitGroup
			for i := range list {
				wg.Add(1)
				go func(p *config.Proxy) {
					defer wg.Done()
					defer logging.Recover(ctx, "gui.probe-all")
					rep, current := c.probeOneCtx(ctx, p)
					if current {
						mu.Lock()
						out[p.Name] = rep
						mu.Unlock()
					}
				}(&list[i])
			}
			wg.Wait()
			op.End(nil, "proxies", len(list))
			return out, nil
		})
	case "/api/companions/candidates":
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		key := ruleKey(r.URL.Query().Get("rule"))
		eff := c.runtimeCfg().EffectiveRules()
		var found *config.Rule
		for i := range eff {
			if ruleKey(eff[i].Process) == key {
				found = &eff[i]
				break
			}
		}
		if found == nil {
			http.NotFound(w, r)
			return
		}
		c.mu.Lock()
		procs := append([]rules.Process(nil), c.liveProcs...)
		ruleProcs := append([]rules.Process(nil), c.liveRuleProcs[key]...)
		ins := c.inspector
		if ins == nil {
			// Create the inspector once and keep it: it caches file metadata
			// and module lists, which a per-request inspector would re-read
			// for every candidate.
			ins = process.NewInspector()
			c.inspector = ins
		}
		sess := c.sess
		c.mu.Unlock()
		if len(procs) == 0 {
			procs = snapshotProcs()
		}
		var direct []engine.DirectProc
		var autoMatches []engine.AutoMatch
		if sess != nil && sess.Running() {
			direct, _, _ = sess.DirectSnapshot()
			autoMatches = sess.AutoMatches()
		}
		cands := rankCandidates(*found, eff, ruleProcs, direct, procs, ins, autoMatches, time.Now())
		if cands == nil {
			cands = []companionCandidate{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"rule": key, "candidates": cands})
	case "/api/direct":
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		since, _ := strconv.ParseUint(r.URL.Query().Get("gen"), 10, 64)
		c.mu.Lock()
		sess := c.sess
		c.mu.Unlock()
		var procs []engine.DirectProc
		var evs []logbuf.Event
		var generation uint64
		if sess != nil {
			procs, evs, generation = sess.DirectSnapshot()
			if !sess.Running() {
				procs = nil
			}
		}
		same := since != 0 && since == generation
		var events []eventView
		if !same {
			events = eventsToViews(evs)
		}
		writeJSON(w, http.StatusOK, directView{
			Procs:      procs,
			Events:     events,
			EventsSame: same,
			Generation: generation,
		})
	case "/api/direct/clear":
		c.post(w, r, func() (any, error) {
			c.mu.Lock()
			sess := c.sess
			c.mu.Unlock()
			sess.ClearDirectEvents()
			if c.hub != nil {
				c.hub.wakeDirect()
			}
			c.notifyState()
			return nil, nil
		})
	case "/api/ru/classify":
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		proc := q.Get("process")
		domain := strings.TrimSpace(q.Get("domain"))
		ipStr := strings.TrimSpace(q.Get("ip"))
		res := ruClassifyView{
			RussianApp: rubypass.IsRussianApp(proc),
			WebView2:   rubypass.IsWebView2(proc),
			Browser:    rubypass.IsBrowserApp(proc),
		}
		if domain != "" || ipStr != "" {
			cfg := c.runtimeCfg()
			if domain != "" {
				isRU := rubypass.IsRussianDomain(domain)
				isExcluded := rubypass.IsExcludedDomain(domain, cfg.RUBypassExclude)
				isDirect := !isExcluded && rubypass.MatchDomain(domain, cfg.EffectiveBypassDomains())
				res.RussianDomain = &isRU
				res.DirectDomain = &isDirect
				res.DomainExcluded = &isExcluded
			}
			if ipStr != "" {
				addr, err := netip.ParseAddr(ipStr)
				valid := err == nil
				res.ValidIP = &valid
				isRU := false
				isExcluded := false
				isYandex := false
				if valid {
					addr = addr.Unmap()
					isRU = rubypass.ContainsAddr(addr)
					isYandex = rubypass.IsYandexDNSIP(addr)
					for _, p := range cfg.ExcludedBypassPrefixes() {
						if p.Contains(addr) {
							isExcluded = true
							break
						}
					}
				}
				res.RussianIP = &isRU
				res.IPExcluded = &isExcluded
				res.YandexDNS = &isYandex
			}
		}
		writeJSON(w, http.StatusOK, res)
	case "/api/icon":
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		c.mu.Lock()
		procs := append([]rules.Process(nil), c.liveProcs...)
		c.mu.Unlock()
		png, ok := icons.getWithProcs(r.URL.Query().Get("path"), procs)
		if !ok {
			// no-store: the URL carries the window token (an <img> cannot
			// send headers), and WebView2's disk cache, which any program of
			// the user can read, is keyed by URL. Misses are remembered by
			// the page; hits are cached in memory here (icons.get).
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Write(png)
	case "/api/processes":
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		apps, err := process.List()
		if err != nil {
			writeErr(w, err)
			return
		}
		if apps == nil {
			apps = []process.App{}
		}
		writeJSON(w, http.StatusOK, apps)
	case "/api/installed":
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		apps := process.InstalledApps()
		if apps == nil {
			apps = []process.Installed{}
		}
		writeJSON(w, http.StatusOK, apps)
	case "/api/update/check":
		c.post(w, r, func() (any, error) {
			ctx, op := logging.StartOp(r.Context(), "update", "update.check", "checking for updates")
			res, err := checkUpdate(ctx, nil, update.URL, version.Version)
			op.End(err)
			if checkErr := c.updateJob.Checked(res); err == nil {
				err = checkErr
			}
			if err != nil {
				return nil, err
			}
			c.mu.Lock()
			c.updateURL = ""
			if res.Available {
				c.updateURL = res.URL
			}
			c.mu.Unlock()
			return res, nil
		})
	case "/api/update/download", "/api/update/status", "/api/update/cancel", "/api/update/apply":
		c.updateAction(w, r)
	case "/api/update/open":
		c.post(w, r, func() (any, error) {
			c.mu.Lock()
			link := c.updateURL
			c.mu.Unlock()
			if link == "" {
				err := errors.New("сначала проверьте обновления")
				logging.Error(r.Context(), "update", logging.EventUpdateOpen, "update page not opened", err)
				return nil, err
			}
			if err := openInBrowser(link); err != nil {
				logging.Error(r.Context(), "update", logging.EventUpdateOpen, "update page not opened", err)
				return nil, err
			}
			logging.Info(r.Context(), "update", logging.EventUpdateOpen, "update page opened")
			return nil, nil
		})
	case "/api/subscription":
		c.post(w, r, func() (any, error) {
			var body struct {
				Name string `json:"name"`
				URL  string `json:"url"`
			}
			if err := readJSON(r, &body); err != nil {
				return nil, err
			}
			_, op := logging.StartOp(r.Context(), "subs", "subs.fetch", "adding subscription")
			err := c.addSub(body.Name, body.URL)
			op.End(err)
			return savedAnswer(err)
		})
	case "/api/subscription/refresh":
		c.post(w, r, func() (any, error) {
			var body struct {
				Name string `json:"name"`
			}
			if err := readJSON(r, &body); err != nil {
				return nil, err
			}
			_, op := logging.StartOp(r.Context(), "subs", "subs.fetch", "refreshing subscription")
			err := c.refreshSub(body.Name)
			op.End(err)
			return nil, err
		})
	case "/api/reveal":
		c.post(w, r, func() (any, error) {
			return nil, revealConfigDir(c.path)
		})
	case "/api/browse":
		c.post(w, r, func() (any, error) {
			if c.hooks.browse == nil {
				return nil, errors.New("выбор файла доступен в окне Windows")
			}
			path, err := c.hooks.browse()
			if err != nil {
				return nil, err
			}
			if path == "" {
				return map[string]any{"path": "", "cancelled": true}, nil
			}
			out := map[string]string{"path": path}
			if mask, ok := rules.VersionMask(path); ok {
				out["mask"] = mask
			}
			return out, nil
		})
	case "/api/log/clear":
		c.post(w, r, func() (any, error) {
			if c.logs != nil {
				c.logs.Clear()
			}
			return nil, nil
		})
	case "/api/log/ui":
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		c.logUI(w, r)
	case "/api/log/level":
		c.post(w, r, func() (any, error) {
			return c.changeLogLevel(r)
		})
	case "/api/logs/export":
		c.post(w, r, func() (any, error) {
			return c.exportLogs(r)
		})
	case "/api/diagnostics/compat":
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		detect := c.detectCompat
		if detect == nil {
			detect = process.DetectCompat
		}
		writeJSON(w, http.StatusOK, detect())
	case "/api/debug/pprof/heap":
		c.heapProfile(w, r)
	case "/api/window":
		c.post(w, r, func() (any, error) {
			var body struct {
				Op string `json:"op"`
			}
			if err := readJSON(r, &body); err != nil {
				return nil, err
			}
			if c.hooks.window != nil {
				c.hooks.window(body.Op)
			}
			return nil, nil
		})
	default:
		http.NotFound(w, r)
	}
}

// heapProfile serves the Go heap profile on /api/debug/pprof/heap for a
// support run. Handler already requires the window token, a loopback Host and
// a same-origin page for every /api/ path; on top of that the endpoint is
// absent unless ASHGATE_PPROF=1, because a heap profile names allocation
// sites (file paths, package internals). runtime/pprof is used directly:
// importing net/http/pprof would register /debug/pprof/ on http.DefaultServeMux
// process-wide.
func (c *controller) heapProfile(w http.ResponseWriter, r *http.Request) {
	if os.Getenv("ASHGATE_PPROF") != "1" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Query().Get("gc") == "1" {
		// A fresh sample: otherwise the profile may describe an old heap.
		runtime.GC()
	}
	debug := 0
	if s := r.URL.Query().Get("debug"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 2 {
			http.Error(w, "debug", http.StatusBadRequest)
			return
		}
		debug = n
	}
	p := rpprof.Lookup("heap")
	if p == nil {
		http.Error(w, "heap profile unavailable", http.StatusInternalServerError)
		return
	}
	if debug == 0 {
		// The compressed protobuf form go tool pprof and `go tool pprof -top`
		// read.
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="heap.prof"`)
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	_ = p.WriteTo(w, debug)
}

func (c *controller) post(w http.ResponseWriter, r *http.Request, fn func() (any, error)) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	body, err := fn()
	if err != nil {
		if errors.Is(err, errForbidden) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		writeErr(w, err)
		return
	}
	if body == nil {
		body = map[string]bool{"ok": true}
	}
	writeJSON(w, http.StatusOK, body)
}

// uiLogEvent is one structured event sent by the page's logbridge.js.
type uiLogEvent struct {
	Event    string         `json:"event"`
	Level    string         `json:"level"`
	Msg      string         `json:"msg"`
	OpID     string         `json:"op_id"`
	ParentID string         `json:"parent_id"`
	Target   string         `json:"target"`
	Old      any            `json:"old"`
	New      any            `json:"new"`
	Meta     map[string]any `json:"meta"`
}

// logUI accepts a batch of UI events on /api/log/ui. It is deliberately
// forgiving: a malformed or oversized batch must never break the window, so
// every answer is 200 {"ok":true} once the request itself is authorized.
func (c *controller) logUI(w http.ResponseWriter, r *http.Request) {
	const maxBody = 256 << 10
	const maxEvents = 100
	defer r.Body.Close()
	var batch struct {
		Events []uiLogEvent `json:"events"`
	}
	// A strict decoder would reject the whole batch on one unknown field;
	// the page is allowed to evolve ahead of this build.
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&batch); err != nil {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	if n := len(batch.Events); n > maxEvents {
		batch.Events = batch.Events[:maxEvents]
	}
	for _, ev := range batch.Events {
		emitUIEvent(r.Context(), ev)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// emitUIEvent sanitizes one page event and writes it through logging. The
// log package redacts secret-looking keys and text on its own; the event name
// and level are still validated here so a page bug cannot scatter arbitrary
// codes through the log.
func emitUIEvent(ctx context.Context, ev uiLogEvent) {
	event := strings.TrimSpace(ev.Event)
	if event == "" || !strings.HasPrefix(event, "ui.") {
		event = logging.EventUIButtonClick
	}
	if len(event) > 64 {
		event = event[:64]
	}
	msg := strings.TrimSpace(ev.Msg)
	if msg == "" {
		msg = event
	}
	if len(msg) > 4000 {
		msg = msg[:4000]
	}
	level := logging.EventLevel(event)
	if strings.TrimSpace(ev.Level) != "" {
		if lvl, ok := logging.ParseLevel(ev.Level); ok {
			level = lvl
		}
	}
	evCtx := ctx
	if id := sanitizeOpID(ev.OpID); id != "" {
		evCtx = logging.WithOpID(evCtx, id)
	}
	if id := sanitizeOpID(ev.ParentID); id != "" {
		evCtx = logging.WithParentID(evCtx, id)
	}
	attrs := make([]any, 0, 2*len(ev.Meta)+6)
	if target := strings.TrimSpace(ev.Target); target != "" {
		attrs = append(attrs, "target", target)
	}
	if ev.Old != nil {
		attrs = append(attrs, "old", ev.Old)
	}
	if ev.New != nil {
		attrs = append(attrs, "new", ev.New)
	}
	// Stable order keeps a record's attributes deterministic in tests and
	// in a diff of two log lines.
	keys := make([]string, 0, len(ev.Meta))
	for k := range ev.Meta {
		if k == "" || k == "event" || k == "component" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		attrs = append(attrs, k, ev.Meta[k])
	}
	logging.Event(evCtx, level, "ui", event, msg, attrs...)
}

// changeLogLevel applies a new global level and/or component overrides to
// the running logger, persists them in config.json and lets the running
// engine pick up the debug flag. No restart is needed.
func (c *controller) changeLogLevel(r *http.Request) (any, error) {
	var body struct {
		Level      string            `json:"level"`
		Components map[string]string `json:"components"`
	}
	if err := readJSONLoose(r, &body); err != nil {
		return nil, err
	}
	level := strings.ToLower(strings.TrimSpace(body.Level))
	if level != "" {
		if _, ok := logging.ParseLevel(level); !ok {
			return nil, errors.New("недопустимый уровень журнала")
		}
	}
	components := make(map[string]string, len(body.Components))
	for name, lvl := range body.Components {
		name = strings.TrimSpace(name)
		lvl = strings.ToLower(strings.TrimSpace(lvl))
		if name == "" {
			return nil, errors.New("пустое имя компонента журнала")
		}
		if _, ok := logging.ParseLevel(lvl); !ok {
			return nil, fmt.Errorf("недопустимый уровень для %s", name)
		}
		components[name] = lvl
	}
	if level == "" && body.Components == nil {
		global, comps := logging.Levels().Snapshot()
		return map[string]any{"level": global, "components": comps}, nil
	}
	c.mu.Lock()
	next := cloneCfg(c.cfg)
	c.mu.Unlock()
	if level != "" {
		next.Log.Level = level
	}
	if body.Components != nil {
		next.Log.Components = components
	}
	ctx, op := logging.StartOp(r.Context(), "diag", "log.level", "changing log level")
	err := c.replaceCtx(ctx, next)
	op.End(err)
	if err != nil {
		return nil, err
	}
	// logging.LevelController emits log.level.change itself (unfiltered), so
	// the record survives even when the new level would hide INFO.
	global, comps := logging.Levels().Snapshot()
	return map[string]any{"level": global, "components": comps}, nil
}

// exportLogs builds the diagnostic ZIP on /api/logs/export. It optionally
// asks where to save it through the window's save dialog, and can reveal the
// result in Explorer.
func (c *controller) exportLogs(r *http.Request) (any, error) {
	var body struct {
		Path   string `json:"path"`
		Prompt *bool  `json:"prompt"`
		Reveal *bool  `json:"reveal"`
	}
	if err := readJSONLoose(r, &body); err != nil {
		return nil, err
	}
	if ExportLogsFunc == nil {
		return nil, errors.New("экспорт логов недоступен")
	}
	ctx, op := logging.StartOp(r.Context(), "diag", "diag.export", "exporting diagnostics")
	defaultName := fmt.Sprintf("ashgate-diag-%s.zip", time.Now().Format("20060102-150405"))
	dest := strings.TrimSpace(body.Path)
	prompt := body.Prompt == nil || *body.Prompt
	usedDialog := false
	if dest == "" && prompt && c.hooks.saveZip != nil {
		picked, err := c.hooks.saveZip(defaultName)
		if err != nil {
			op.End(err)
			return nil, err
		}
		if picked == "" {
			op.End(nil)
			return map[string]any{"cancelled": true}, nil
		}
		dest = picked
		usedDialog = true
	}
	if dest == "" {
		dest = filepath.Join(filepath.Dir(logging.LogDir()), "exports", defaultName)
	} else {
		clean, err := validateExportPath(dest)
		if err != nil {
			op.End(err)
			return nil, err
		}
		dest = clean
		if st, err := os.Stat(dest); err == nil && st.IsDir() {
			dest = filepath.Join(dest, defaultName)
		} else if !strings.EqualFold(filepath.Ext(dest), ".zip") {
			err := errors.New("файл экспорта должен иметь расширение .zip")
			op.End(err)
			return nil, err
		}
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		op.End(err)
		return nil, err
	}
	out, err := ExportLogsFunc(ctx, c.path, dest)
	if err != nil {
		op.End(err)
		return nil, err
	}
	if out == "" {
		out = dest
	}
	op.End(nil, "path", out)
	reveal := !usedDialog
	if body.Reveal != nil {
		reveal = *body.Reveal
	}
	if reveal && runtime.GOOS == "windows" {
		// Best effort: the archive exists already, Explorer is a convenience.
		_ = startReaped(exec.Command(explorerExe(), "/select,"+out))
	}
	return map[string]any{"ok": true, "path": out}, nil
}

type stateView struct {
	Version    string                  `json:"version"`
	Build      version.Info            `json:"build"`
	Path       string                  `json:"path"`
	Running    bool                    `json:"running"`
	Active     int64                   `json:"active"`
	TCP        int                     `json:"tcp"`
	UDP        int                     `json:"udp"`
	BytesUp    int64                   `json:"bytesUp"`
	BytesDown  int64                   `json:"bytesDown"`
	Admin      bool                    `json:"admin"`
	Driver     bool                    `json:"driver"`
	Error      string                  `json:"error"`
	Notice     string                  `json:"notice,omitempty"`
	Theme      string                  `json:"theme"`
	Autostart  bool                    `json:"autostart"`
	Config     *config.Config          `json:"config"`
	Checks     map[string]probe.Report `json:"checks"`
	Bridges    map[string]vless.Status `json:"bridges"`
	KillSwitch ksView                  `json:"killSwitch"`
	RuleStats  map[string]ruleStatView `json:"ruleStats"`
	Subs       map[string]subView      `json:"subs"`
	// Alive: rule key -> its app is running. Absent until the first scan.
	Alive map[string]bool `json:"alive,omitempty"`
	// RuleMasks: rule key -> the rule's path generalized for versioned
	// (Squirrel) folders, for rules whose saved path still names one
	// version. The page offers to apply it; nothing changes on its own.
	RuleMasks map[string]string `json:"ruleMasks,omitempty"`
	// RuleMembers: rule key -> its companions and the processes it caught.
	RuleMembers map[string][]ruleMemberView `json:"ruleMembers,omitempty"`
	// RuleHints: rule key -> a suggested missing companion, or a quiet mark.
	RuleHints map[string]ruleHintView `json:"ruleHints,omitempty"`
	// DirectCount is the number of programs sending direct traffic now.
	DirectCount int `json:"directCount,omitempty"`
	// Hidden tells the page it is in the tray, so it polls slowly.
	Hidden     bool        `json:"hidden,omitempty"`
	Events     []eventView `json:"events"`
	EventsSame bool        `json:"eventsSame,omitempty"`
	Generation uint64      `json:"generation"`
	// Goroutines is for the end-to-end leak checks; the window ignores it.
	Goroutines int `json:"goroutines"`
	// LogLevel, LogComponents and LogDir are the live structured-logging
	// settings and destination; they are additive fields.
	LogLevel      string                 `json:"logLevel"`
	LogComponents map[string]string      `json:"logComponents,omitempty"`
	LogDir        string                 `json:"logDir"`
	SystemDNS     engine.SystemDNSHealth `json:"systemDNS"`
	RUStats       engine.RUStats         `json:"ruStats"`
	RUPreset      ruPresetView           `json:"ruPreset"`
}

type ruPresetView struct {
	Domains  int `json:"domains"`
	V4Ranges int `json:"v4Ranges"`
	V6Ranges int `json:"v6Ranges"`
}

type ruClassifyView struct {
	RussianApp     bool  `json:"russianApp"`
	WebView2       bool  `json:"webView2"`
	Browser        bool  `json:"browser"`
	RussianDomain  *bool `json:"russianDomain,omitempty"`
	DirectDomain   *bool `json:"directDomain,omitempty"`
	DomainExcluded *bool `json:"domainExcluded,omitempty"`
	ValidIP        *bool `json:"validIP,omitempty"`
	RussianIP      *bool `json:"russianIP,omitempty"`
	IPExcluded     *bool `json:"ipExcluded,omitempty"`
	YandexDNS      *bool `json:"yandexDNS,omitempty"`
}

type eventView struct {
	Time       string `json:"time"`
	Process    string `json:"process"`
	PID        uint32 `json:"pid"`
	Proto      string `json:"proto"`
	Dest       string `json:"dest"`
	Domain     string `json:"domain,omitempty"`
	Via        string `json:"via"`
	Status     string `json:"status"`
	BytesUp    int64  `json:"bytesUp"`
	BytesDown  int64  `json:"bytesDown"`
	Error      string `json:"error,omitempty"`
	Parent     string `json:"parent,omitempty"`
	Path       string `json:"path,omitempty"`
	RUViaProxy bool   `json:"ruViaProxy,omitempty"`
	RUBypassed bool   `json:"ruBypassed,omitempty"`
}

// cfgCache holds immutable values derived from a single (cfgGen, cfg) pair
// so high-frequency /api/state polls avoid cloning/masking the config or
// recompiling rule matchers when nothing in the configuration changed.
type cfgCache struct {
	gen             uint64
	src             *config.Config
	masked          *config.Config
	masks           map[string]string
	ruleCompanions  []compiledRuleCompanions
	scanRules       *compiledScanRules
	killWanted      bool
	theme           string
	sysTunnel       bool
	sysDNSProxyName string
	sysDNSProxySub  bool
}

// ensureCfgCacheLocked returns the current cfgCache, rebuilding it when cfgGen
// or the c.cfg pointer changed. Callers hold c.mu.
func (c *controller) ensureCfgCacheLocked() *cfgCache {
	if cc := c.cfgCache; cc != nil && cc.gen == c.cfgGen && cc.src == c.cfg {
		return cc
	}
	cc := buildCfgCache(c.cfgGen, c.cfg)
	c.cfgCache = cc
	return cc
}

func buildCfgCache(gen uint64, src *config.Config) *cfgCache {
	masked := cloneCfg(src)
	maskProxySecrets(masked)
	theme := masked.UI.Theme
	if theme == "" {
		theme = "dark"
	}
	var sysProxyName string
	var sysProxySub bool
	if p, ok := selectSystemDNSProxy(masked); ok {
		sysProxyName = p.Name
		sysProxySub = p.Sub != nil
	}
	return &cfgCache{
		gen:             gen,
		src:             src,
		masked:          masked,
		masks:           ruleMasks(masked),
		ruleCompanions:  compileRuleCompanions(masked),
		scanRules:       compileScanRules(masked.Rules),
		killWanted:      killWanted(masked),
		theme:           theme,
		sysTunnel:       masked.DNS.SystemTunnel(),
		sysDNSProxyName: sysProxyName,
		sysDNSProxySub:  sysProxySub,
	}
}

func (c *controller) snapshot() stateView {
	return c.snapshotSince(0)
}

// snapshotSince leaves Events out and sets EventsSame when the caller
// already saw log generation since.
func (c *controller) snapshotSince(since uint64) stateView {
	return c.snapshotFor(since, true)
}

// snapshotFor builds stateView for /api/state. When wantAlive is false (tabs
// other than "rules"), it skips triggering refreshAlive/refreshHints while
// still returning the last cached alive/member maps.
func (c *controller) snapshotFor(since uint64, wantAlive bool) stateView {
	hidden := c.isHidden()
	c.refreshAuto()
	if !hidden && wantAlive {
		// A tray window or non-rules tab never shows the running-app scan or
		// its hints, so skip both.
		c.refreshAlive()
		c.refreshHints()
	}

	c.mu.Lock()
	cc := c.ensureCfgCacheLocked()
	sess := c.sess
	logs := c.logs
	errText := c.errText
	auto := c.auto
	notice := c.notice
	c.notice = ""
	checks := make(map[string]probe.Report, len(c.checks))
	for k, v := range c.checks {
		checks[k] = v
	}
	bridges := make(map[string]vless.Status, len(c.bridgeSt))
	for k, v := range c.bridgeSt {
		if v.PubPass != "" {
			v.PubPass = config.MaskedSecret
		}
		bridges[k] = v
	}
	subsSnap := c.subViewsLocked()
	alive := c.alive
	liveMembers := c.liveMembers
	hints := c.hintsCache
	ksMissing := append([]string(nil), c.ksMissing...)
	ksErr := c.ksErr
	ksFirewallWarn := c.ksFirewallWarn
	ksFirewallNote := c.ksFirewallNote
	ruFallback := c.ruFallback.snapshot()
	var sysDNSSubErr string
	if cc.sysTunnel && cc.sysDNSProxySub {
		if g := c.subs[cc.sysDNSProxyName]; g != nil {
			if g.openErr != "" {
				sysDNSSubErr = g.openErr
			} else if len(g.entries) == 0 {
				sysDNSSubErr = "в подписке нет рабочих серверов"
			}
		}
	}
	c.mu.Unlock()

	now := time.Now()
	running := sess != nil && sess.Running()
	var stats map[string]engine.RuleStat
	var autoMatches []engine.AutoMatch
	var directCount int
	var tcp, udp int
	var up, down int64
	var active int64
	var ruStats engine.RUStats
	var sysDNS engine.SystemDNSHealth
	if sess != nil {
		stats = sess.RuleStats()
		if running {
			autoMatches = sess.AutoMatches()
			directCount = sess.DirectCount(now, directRecent)
		}
		active = sess.Active()
		tcp, udp = sess.FlowCounts()
		up, down = sess.Traffic()
		if e := sess.Err(); e != nil && !running {
			errText = e.Error()
		}
		ruStats = sess.RUStats()
		sysDNS = sess.SystemDNSHealth()
	}
	if !running {
		hints = nil
	}
	members := buildRuleMembersCompiled(cc.ruleCompanions, stats, liveMembers, autoMatches)
	g := gen(logs)
	var events []eventView
	same := since != 0 && since == g
	if !same {
		events = eventViews(logs)
	}
	logLevel, logComponents := logging.Levels().Snapshot()
	ruStats = mergeRUStats(ruStats, ruFallback)
	if sysDNS.LastError != "" {
		sysDNS.LastError = logging.SanitizeText(sysDNS.LastError)
	}
	if running && cc.sysTunnel {
		sysDNS.Enabled = true
		if cc.sysDNSProxyName != "" {
			if sysDNS.Proxy == "" {
				sysDNS.Proxy = cc.sysDNSProxyName
			}
			name := sysDNS.Proxy
			if st, ok := bridges[name]; ok && st.Err != "" {
				sysDNS.Degraded = true
				if sysDNS.LastError == "" {
					sysDNS.LastError = logging.SanitizeText(st.Err)
				}
			} else if name == cc.sysDNSProxyName && sysDNSSubErr != "" {
				sysDNS.Degraded = true
				if sysDNS.LastError == "" {
					if sysDNSSubErr == "в подписке нет рабочих серверов" {
						sysDNS.LastError = sysDNSSubErr
					} else {
						sysDNS.LastError = logging.SanitizeText(sysDNSSubErr)
					}
				}
			}
		}
	}
	v4Ranges, v6Ranges := rubypass.Stats()
	ksSnap := ksView{
		On:              cc.killWanted,
		Blocked:         []string{},
		Missing:         ksMissing,
		Error:           ksErr,
		FirewallWarning: ksFirewallWarn,
		FirewallNote:    ksFirewallNote,
	}
	if c.hooks.firewall != nil {
		ksSnap.Blocked = c.hooks.firewall.Blocked()
	}
	var ruleStats map[string]ruleStatView
	if sess != nil {
		c.mu.Lock()
		if c.sess == sess {
			ruleStats = c.ruleStatsLocked(now, stats)
		}
		c.mu.Unlock()
	}
	if ruleStats == nil {
		ruleStats = map[string]ruleStatView{}
	}
	return stateView{
		Version:       version.Version,
		Build:         version.Build(),
		Path:          c.path,
		Running:       running,
		Active:        active,
		TCP:           tcp,
		UDP:           udp,
		BytesUp:       up,
		BytesDown:     down,
		Admin:         c.hooks.admin,
		Driver:        running,
		Error:         errText,
		Notice:        notice,
		Theme:         cc.theme,
		Autostart:     auto,
		Config:        cc.masked,
		Checks:        checks,
		Bridges:       bridges,
		KillSwitch:    ksSnap,
		RuleStats:     ruleStats,
		Subs:          subsSnap,
		Alive:         alive,
		RuleMasks:     cc.masks,
		RuleMembers:   members,
		RuleHints:     hints,
		DirectCount:   directCount,
		Hidden:        hidden,
		Events:        events,
		EventsSame:    same,
		Generation:    g,
		Goroutines:    runtime.NumGoroutine(),
		LogLevel:      logLevel,
		LogComponents: logComponents,
		LogDir:        logging.LogDir(),
		SystemDNS:     sysDNS,
		RUStats:       ruStats,
		RUPreset: ruPresetView{
			Domains:  rubypass.BuiltinDomainsCount(),
			V4Ranges: v4Ranges,
			V6Ranges: v6Ranges,
		},
	}
}

// refreshAuto reads the autostart task once, at the first state request,
// asynchronously so /api/state never blocks on schtasks.exe. Later reads
// happen only when the Settings page opens (askAuto) and the value is set by
// a change.
func (c *controller) refreshAuto() {
	if c.hooks.autostart == nil {
		return
	}
	c.mu.Lock()
	first := c.autoAt.IsZero() && !c.autoBusy
	if first {
		c.autoBusy = true
	}
	c.mu.Unlock()
	if first {
		go func() {
			defer logging.Recover(c.baseCtx(), "gui.read-auto")
			c.readAuto()
		}()
	}
}

// askAuto re-reads the autostart task in the background.
func (c *controller) askAuto() {
	if c.hooks.autostart == nil {
		return
	}
	c.mu.Lock()
	run := !c.autoAt.IsZero() && !c.autoBusy
	if run {
		c.autoBusy = true
	}
	c.mu.Unlock()
	if run {
		go func() {
			defer logging.Recover(c.baseCtx(), "gui.read-auto")
			c.readAuto()
		}()
	}
}

func (c *controller) readAuto() {
	on, err := c.hooks.autostart()
	c.mu.Lock()
	prev := c.auto
	c.autoAt = time.Now()
	c.autoBusy = false
	if err == nil {
		c.auto = on
	}
	c.mu.Unlock()
	if err == nil && prev != on {
		c.notifyState()
	}
}

func (c *controller) running() (bool, int64, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess == nil || !c.sess.Running() {
		return false, 0, c.errText
	}
	return true, c.sess.Active(), ""
}

// Once startup fails or capture ends, syncKill must install permanent
// rules before it can release the temporary transfer blocks.
func (c *controller) clearUpdateResume() bool {
	c.ksMu.Lock()
	defer c.ksMu.Unlock()
	resuming := c.updateResume
	c.updateResume = false
	return resuming
}

func (c *controller) start() error {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("Ashgate завершает работу")
	}
	if c.sess != nil && c.sess.Running() {
		c.mu.Unlock()
		return nil
	}
	cfg := c.materializeLocked(cloneCfg(c.cfg))
	startGen := c.cfgGen
	logs := c.logs
	c.mu.Unlock()
	startSession := c.startSession
	customStart := startSession != nil
	if startSession == nil {
		startSession = rt.StartWith
	}
	sess, err := startSession(context.Background(), cfg, logs, c.bridges)
	if err != nil {
		c.mu.Lock()
		c.errText = err.Error()
		closed := c.closed
		c.mu.Unlock()
		if !closed && c.clearUpdateResume() {
			_ = c.syncKill()
		}
		c.notifyState()
		c.notifyTrayNow()
		return err
	}
	// Hold applyMu BEFORE publishing c.sess so neither ksLoop nor a
	// concurrent replace's kickKill can see c.sess != nil and lift the kill
	// switch before bridges and sess.Apply(rcfg) finish reconciling.
	// Lock order: startMu -> applyMu -> c.mu.
	c.applyMu.Lock()
	c.mu.Lock()
	closedNow := c.closed
	cfgChanged := c.cfgGen != startGen
	c.mu.Unlock()
	if closedNow {
		c.applyMu.Unlock()
		stopUnpublished(sess)
		return errors.New("Ashgate завершает работу")
	}
	var applyErr error
	if customStart || c.applySession != nil || cfgChanged || c.bridges == nil {
		rcfg := c.runtimeCfg()
		wired, _ := c.syncBridgesWired(rcfg)
		if sess.Running() {
			if c.applySession != nil {
				applyErr = c.applySession(sess, wired)
			} else if c.bridges != nil {
				applyErr = sess.ApplyWired(wired)
			} else {
				applyErr = sess.Apply(rcfg)
			}
		}
	} else {
		// rt.StartWith already synced c.bridges and applied cfg to the new
		// engine; only refresh controller's cached bridge status map.
		st := c.bridges.Snapshot()
		c.mu.Lock()
		c.bridgeSt = st
		c.mu.Unlock()
	}
	if applyErr != nil && !errors.Is(applyErr, rt.ErrNoEngine) {
		c.mu.Lock()
		c.errText = applyErr.Error()
		closed := c.closed
		c.mu.Unlock()
		c.applyMu.Unlock()
		stopUnpublished(sess)
		if !closed && c.clearUpdateResume() {
			_ = c.syncKill()
		}
		c.notifyState()
		c.notifyTrayNow()
		return applyErr
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.applyMu.Unlock()
		stopUnpublished(sess)
		return errors.New("Ashgate завершает работу")
	}
	c.sess = sess
	c.globalSession = true
	c.errText = ""
	c.ksDiscovered = nil
	c.ksStopSynced = nil
	c.stopKillFlushLocked()
	// Unlock before anything below takes c.mu again: sync.Mutex is not
	// reentrant, and holding it here froze the window on Start (0.7.1).
	c.mu.Unlock()
	c.applyMu.Unlock()
	c.wakeSubs()
	c.wakeKS()
	sess.SetOnKillSwitchTarget(c.noteKillTarget)
	if c.hub != nil {
		onDirect := func() {
			c.hub.wakeDirect()
			c.notifyState()
		}
		sess.SetOnDirectChange(onDirect)
	}
	sess.SetOnFlowChange(c.notifyTray)
	if ss := c.activeSSESession(); ss != nil && ss != sess {
		if c.hub != nil {
			onDirect := func() {
				c.hub.wakeDirect()
				c.notifyState()
			}
			ss.SetOnDirectChange(onDirect)
		}
		ss.SetOnFlowChange(c.notifyTray)
	}
	c.notifyState()
	c.notifyTrayNow()
	if c.hub != nil {
		c.hub.wakeTraffic()
		c.hub.wakeAlive()
	}
	// Capture is up, so the firewall block can be lifted. Wait for it (and
	// for the guard), like stop does: until then proxied apps are still
	// blocked, and the window would already say "running". Persist targets
	// before starting the failure watcher so blockNow has them on an early
	// failure.
	_ = c.syncKill()
	c.sessWg.Add(1)
	go func() {
		defer c.sessWg.Done()
		defer logging.Recover(c.baseCtx(), "gui.session-watch")
		select {
		case <-sess.Failed():
			c.blockNow() // see killswitch.go
			c.notifyState()
			c.notifyTrayNow()
			if c.hub != nil {
				c.hub.wakeTraffic()
			}
			<-sess.Done()
		case <-sess.Done():
		}
		c.mu.Lock()
		if c.sess == sess {
			if e := sess.Err(); e != nil {
				c.errText = e.Error()
			}
		}
		closed := c.closed
		stopSynced := c.ksStopSynced == sess
		if stopSynced {
			c.ksStopSynced = nil
		}
		c.mu.Unlock()
		if !closed && !stopSynced {
			// Capture ended, by Stop or by a failure: block proxied apps
			// before clearing discovered targets.
			c.clearUpdateResume()
			_ = c.syncKill()
		}
		c.mu.Lock()
		if c.sess == sess {
			c.ksDiscovered = nil
			c.stopKillFlushLocked()
		}
		c.mu.Unlock()
		c.wakeSubs()
		c.wakeKS()
		c.notifyState()
		c.notifyTrayNow()
		if c.hub != nil {
			c.hub.wakeTraffic()
			c.hub.wakeAlive()
		}
	}()
	return nil
}

func stopUnpublished(sess *rt.Session) {
	if sess == nil {
		return
	}
	sess.Stop()
	select {
	case <-sess.Done():
	case <-time.After(8 * time.Second):
	}
}

func (c *controller) stop() error {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	return c.stopLocked()
}

// stopLocked stops the current capture session. Callers hold startMu.
func (c *controller) stopLocked() error {
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return nil
	}
	c.clearUpdateResume()
	if !sess.Running() {
		c.mu.Lock()
		c.globalSession = false
		c.mu.Unlock()
		err := c.stopBlock()
		c.mu.Lock()
		if c.sess == sess {
			c.ksDiscovered = nil
			c.stopKillFlushLocked()
		}
		closing := c.closed
		c.mu.Unlock()
		if err != nil {
			if closing {
				logging.Warn(c.baseCtx(), "killswitch", logging.EventKillSwitchSync,
					"kill switch sync failed during shutdown", "err", err)
				return nil
			}
			return fmt.Errorf("не удалось синхронизировать kill switch: %w", err)
		}
		c.notifyState()
		c.notifyTrayNow()
		if c.hub != nil {
			c.hub.wakeTraffic()
			c.hub.wakeAlive()
		}
		return nil
	}
	// Block before capture stops, so there is no moment when proxied
	// applications could connect directly.
	c.mu.Lock()
	c.stopping = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.stopping = false
		c.mu.Unlock()
	}()
	if err := c.stopBlock(); err != nil {
		c.mu.Lock()
		closing := c.closed
		wanted := c.cfg != nil && killWanted(c.cfg)
		c.mu.Unlock()
		if !closing {
			return fmt.Errorf("не удалось включить kill switch (%w) — перехват остаётся активным, чтобы избежать утечки трафика", err)
		}
		// Shutdown cannot keep capture running. Drop the permits before
		// stopping WinDivert even if installing emergency blocks failed.
		if wanted && c.hooks.firewall != nil {
			c.ksMu.Lock()
			_ = c.hooks.firewall.Disarm()
			c.ksMu.Unlock()
		}
		logging.Warn(c.baseCtx(), "killswitch", logging.EventKillSwitchSync,
			"kill switch failed during shutdown; stopping capture anyway", "err", err)
	} else {
		c.mu.Lock()
		if c.sess == sess {
			c.ksStopSynced = sess
		}
		c.mu.Unlock()
	}
	sess.Stop()
	select {
	case <-sess.Done():
	case <-time.After(c.waitLimit(8 * time.Second)):
		return errors.New("движок не остановился за 8 секунд")
	}
	c.mu.Lock()
	release := c.sess == sess && globalKill(c.cfg)
	if c.sess == sess {
		c.globalSession = false
		c.ksDiscovered = nil
		c.stopKillFlushLocked()
	}
	c.mu.Unlock()
	if release {
		if err := c.syncKill(); err != nil {
			return err
		}
	}
	c.notifyState()
	c.notifyTrayNow()
	if c.hub != nil {
		c.hub.wakeTraffic()
		c.hub.wakeAlive()
	}
	return nil
}

func (c *controller) replace(next *config.Config) error {
	return c.replaceCtx(context.Background(), next)
}

// replaceCtx is replace with the operation context of the call that caused
// it, so the config.diff record carries the same op_id as the request.
func (c *controller) replaceCtx(ctx context.Context, next *config.Config) error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	return c.replaceLockedCtx(ctx, next)
}

// replaceLocked is replace for a caller that holds saveMu: it can copy the
// current config, change it and save it with no other save in between.
func (c *controller) replaceLocked(next *config.Config) error {
	return c.replaceLockedCtx(context.Background(), next)
}

// replaceConfigCtx handles POST /api/config with optional proxy rename
// hints for restoring masked secrets and test-token kill-switch restrictions.
func (c *controller) replaceConfigCtx(ctx context.Context, next *config.Config, renamedProxies map[string]string, isTest bool) error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	return c.replaceLockedFullCtx(ctx, next, renamedProxies, isTest)
}

func (c *controller) replaceLockedCtx(ctx context.Context, next *config.Config) error {
	return c.replaceLockedFullCtx(ctx, next, nil, false)
}

func (c *controller) replaceLockedFullCtx(ctx context.Context, next *config.Config, renamedProxies map[string]string, isTest bool) error {
	if c.updateFrozen {
		return errUpdateFrozen
	}
	c.mu.Lock()
	old := c.cfg
	prevOwned := cloneTestRuleOwnershipMap(c.testRules)
	c.mu.Unlock()
	if next != nil && next.Extra == nil && old != nil {
		next.Extra = old.Extra
	}
	keepRenamedSubs(next, old, renamedProxies)
	keepSubs(next, old)
	if next != nil && old != nil {
		// The window may not redirect where the elevated process logs.
		next.Log.File = old.Log.File
	}
	cp := cloneCfg(next)
	restoreMaskedSecrets(cp, old, renamedProxies)
	cp.ApplyDefaults()
	if isTest && testTokenWeakensProtection(old, cp, prevOwned) {
		return errForbidden
	}
	if err := cp.Validate(); err != nil {
		return errors.New(ruConfig(err))
	}
	if err := cp.CheckDNSServers(); err != nil {
		return errors.New(ruConfig(err))
	}
	nextOwned := updateTestRuleOwnership(prevOwned, old, cp, isTest)
	if err := config.Save(c.path, cp); err != nil {
		return err
	}
	if !testRuleOwnershipEqual(prevOwned, nextOwned) {
		if ownPath := c.testRuleOwnershipPath(); ownPath != "" {
			if err := saveTestRuleOwnership(ownPath, nextOwned); err != nil {
				logging.Error(ctx, "config", logging.EventConfigSaveEnd, "failed to save test rule ownership", err, "path", ownPath)
			}
		}
	}
	// The config was saved: apply the logging settings at once and record a
	// redacted summary of what changed, so a support ZIP explains the state.
	applyLogLevels(cp)
	if changes := configDiffChanges(old, cp); len(changes) > 0 {
		logging.Event(ctx, slog.LevelInfo, "config", logging.EventConfigDiff, "configuration changed", "changes", changes)
	}
	c.mu.Lock()
	c.cfg = cp
	c.testRules = nextOwned
	c.cfgGen++
	c.hintsCache = nil
	c.hintsAt = time.Time{}
	c.hintsGen++
	// Rules changed: the next poll must rescan processes right away instead of
	// showing the old alive/member map until the interval passes.
	c.aliveAt = time.Time{}
	pruneProbe := func(name string) {
		if old == nil {
			c.forgetProbeLocked(name)
			return
		}
		prev, had := old.ProxyByName(name)
		cur, has := cp.ProxyByName(name)
		if !had || !has || !sameProxy(prev, cur) {
			c.forgetProbeLocked(name)
		}
	}
	for name := range c.checks {
		pruneProbe(name)
	}
	for name := range c.probing {
		pruneProbe(name)
	}
	c.syncSubsLocked(cp, time.Now())
	if !c.captureActiveLocked(c.sess) || !sameKillRules(old, cp) {
		c.ksDiscovered = nil
		c.stopKillFlushLocked()
	}
	c.mu.Unlock()
	c.syncTestAPI(ctx, "config")
	c.notifyState()
	if c.hub != nil {
		c.hub.wakeAlive()
	}
	if old != nil && engineView(old) == engineView(cp) {
		// Only window settings changed (theme, a collapsed group): nothing
		// for the bridges, the engine or the kill switch to redo. Applying
		// would also clear the engine's per-connection caches.
		return nil
	}
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	rcfg := c.runtimeCfg()
	c.mu.Lock()
	sess := c.sess
	running := sess != nil && sess.Running()
	c.mu.Unlock()
	wired, syncErr := c.syncBridgesWired(rcfg)
	if running && globalKill(rcfg) && !globalKill(old) {
		if err := c.syncKill(); err != nil && syncErr == nil {
			syncErr = err
		}
	}
	if running {
		var err error
		if c.bridges != nil {
			err = sess.ApplyWired(wired)
		} else {
			err = sess.Apply(rcfg)
		}
		if err != nil && syncErr == nil {
			syncErr = err
		}
	}
	if globalKill(old) && !globalKill(rcfg) {
		if err := c.syncKill(); err != nil && syncErr == nil {
			syncErr = err
		}
	} else {
		c.kickKill()
	}
	if syncErr != nil {
		return &applyWarning{msg: ruConfig(syncErr)}
	}
	return nil
}

// applyWarning means the config was saved, but the VLESS bridges or the
// running engine did not take all of it (a busy port, for one). The window
// shows it as a warning, not as a failed save.
type applyWarning struct{ msg string }

func (w *applyWarning) Error() string { return w.msg }

// savedAnswer is the reply to a save: a warning still means saved.
func savedAnswer(err error) (any, error) {
	var warn *applyWarning
	if errors.As(err, &warn) {
		return map[string]any{"ok": true, "warning": warn.msg}, nil
	}
	return nil, err
}

// applyLogLevels pushes a saved config's logging settings into the running
// level controller. The controller is read on every record, so this takes
// effect without a restart; the engine picks up its own verbose flag when the
// config is applied to the session.
func applyLogLevels(cfg *config.Config) {
	if cfg == nil {
		return
	}
	lc := logging.Levels()
	if lvl, ok := logging.ParseLevel(cfg.Log.Level); ok {
		lc.SetLevel(lvl)
	}
	lc.SetComponents(cfg.Log.Components)
}

// configDiffMax bounds the change list; a pathological config must not turn
// one save into a giant log record.
const configDiffMax = 40

// resolverMode normalizes dns.systemResolver for comparison. The field is
// omitempty, so a stored default is "", while the UI sends "tunnel"; both mean
// the same mode and the difference between them is noise, not a change.
func resolverMode(v string) string {
	if v == "" {
		return "tunnel"
	}
	return v
}

// configDiffChanges describes the difference between two configs for the
// config.diff record. It never emits proxy passwords, usernames, links, VLESS
// UUIDs/REALITY keys or subscription secrets: credentials are reported as a
// change, addresses only through logging.MaskServerAddr.
func configDiffChanges(old, next *config.Config) []string {
	if old == nil || next == nil {
		return nil
	}
	out := make([]string, 0, 16)
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }

	if old.UDPUnsupported != next.UDPUnsupported {
		add("udpUnsupported: %s → %s", old.UDPUnsupported, next.UDPUnsupported)
	}
	if old.BypassPrivate != next.BypassPrivate {
		add("bypassPrivate: %t → %t", old.BypassPrivate, next.BypassPrivate)
	}
	if old.GlobalProxy != next.GlobalProxy {
		add("globalProxy: %s → %s", old.GlobalProxy, next.GlobalProxy)
	}
	if old.KillSwitch != next.KillSwitch {
		add("killSwitch: %t → %t", old.KillSwitch, next.KillSwitch)
	}
	if old.AllowLocalTests != next.AllowLocalTests {
		add("allowLocalTests: %t → %t", old.AllowLocalTests, next.AllowLocalTests)
	}
	if old.DNS.Mode != next.DNS.Mode {
		add("dns.mode: %s → %s", old.DNS.Mode, next.DNS.Mode)
	}
	if !sameStrings(old.DNS.Servers, next.DNS.Servers) {
		add("dns.servers: %s → %s", strings.Join(old.DNS.Servers, ", "), strings.Join(next.DNS.Servers, ", "))
	}
	if resolverMode(old.DNS.SystemResolver) != resolverMode(next.DNS.SystemResolver) {
		add("dns.systemResolver: %s → %s", resolverMode(old.DNS.SystemResolver), resolverMode(next.DNS.SystemResolver))
	}
	if old.DNS.SystemResolverProxy != next.DNS.SystemResolverProxy {
		add("dns.systemResolverProxy: %s → %s", old.DNS.SystemResolverProxy, next.DNS.SystemResolverProxy)
	}
	if !strings.EqualFold(old.Log.Level, next.Log.Level) {
		add("log.level: %s → %s", old.Log.Level, next.Log.Level)
	}
	if !sameStringMap(old.Log.Components, next.Log.Components) {
		for _, name := range unionKeys(old.Log.Components, next.Log.Components) {
			prev, had := old.Log.Components[name]
			cur, has := next.Log.Components[name]
			switch {
			case !had:
				add("log.components[%s]: добавлен (%s)", name, cur)
			case !has:
				add("log.components[%s]: убран", name)
			case !strings.EqualFold(prev, cur):
				add("log.components[%s]: %s → %s", name, prev, cur)
			}
		}
	}
	if old.UI.Theme != next.UI.Theme {
		add("ui.theme: %s → %s", old.UI.Theme, next.UI.Theme)
	}
	if !sameStrings(old.DirectDomains, next.DirectDomains) {
		add("directDomains: %d → %d", len(old.DirectDomains), len(next.DirectDomains))
	}
	if old.RUProtectionEnabled() != next.RUProtectionEnabled() {
		add("ruProtection: %t → %t", old.RUProtectionEnabled(), next.RUProtectionEnabled())
	}
	if old.RUProtectPublishedEnabled() != next.RUProtectPublishedEnabled() {
		add("ruProtectPublished: %t → %t", old.RUProtectPublishedEnabled(), next.RUProtectPublishedEnabled())
	}
	if !sameStrings(old.RUBypassExclude, next.RUBypassExclude) {
		add("ruBypassExclude: %d → %d", len(old.RUBypassExclude), len(next.RUBypassExclude))
	}
	diffProxies(old.Proxies, next.Proxies, add)
	diffRules(old.Rules, next.Rules, add)
	diffGroups(old.Groups, next.Groups, add)

	if len(out) > configDiffMax {
		more := len(out) - configDiffMax
		out = append(out[:configDiffMax], fmt.Sprintf("… и ещё %d изменений", more))
	}
	return out
}

func diffProxies(old, next []config.Proxy, add func(string, ...any)) {
	oldByName := make(map[string]config.Proxy, len(old))
	for _, p := range old {
		oldByName[p.Name] = p
	}
	nextByName := make(map[string]config.Proxy, len(next))
	for _, p := range next {
		nextByName[p.Name] = p
	}
	for _, name := range unionKeys(oldByName, nextByName) {
		prev, had := oldByName[name]
		cur, has := nextByName[name]
		switch {
		case !had:
			add("прокси %q добавлен", name)
			continue
		case !has:
			add("прокси %q удалён", name)
			continue
		}
		if prev.Type != cur.Type {
			add("прокси %q: тип %s → %s", name, prev.Type, cur.Type)
		}
		if prev.Address != cur.Address {
			add("прокси %q: адрес %s → %s", name, logging.MaskServerAddr(prev.Address), logging.MaskServerAddr(cur.Address))
		}
		if prev.Username != cur.Username || prev.Password != cur.Password ||
			prev.LocalUser != cur.LocalUser || prev.LocalPass != cur.LocalPass {
			add("прокси %q: учётные данные изменены", name)
		}
		if prev.Link != cur.Link || vlessSecretsDiffer(prev.VLESS, cur.VLESS) {
			add("прокси %q: ключи VLESS изменены", name)
		}
		if vlessExtraDiffer(prev.VLESS, cur.VLESS) {
			add("прокси %q: параметры XHTTP (extra) изменены", name)
		}
		if subscriptionDiffers(prev, cur) {
			add("прокси %q: подписка изменена", name)
		}
		if prev.SOCKSPort != cur.SOCKSPort {
			add("прокси %q: локальный порт %d → %d", name, prev.SOCKSPort, cur.SOCKSPort)
		}
	}
}

// vlessSecretsDiffer reports a change in the VLESS credential fields. The
// values themselves are never formatted into a diff line.
func vlessSecretsDiffer(a, b *vless.Params) bool {
	if a == nil || b == nil {
		return a != b
	}
	return a.UUID != b.UUID || a.PublicKey != b.PublicKey || a.ShortID != b.ShortID ||
		a.SpiderX != b.SpiderX || a.PinnedSHA256 != b.PinnedSHA256
}

// vlessExtraDiffer reports a semantic change in VLESS XHTTP extra JSON after
// normalizing nil/empty/whitespace/key order. Raw Extra contents are never logged.
func vlessExtraDiffer(a, b *vless.Params) bool {
	return !bytes.Equal(canonicalExtraBytes(a), canonicalExtraBytes(b))
}

func canonicalExtraBytes(p *vless.Params) []byte {
	if p == nil {
		return nil
	}
	raw := bytes.TrimSpace(p.Extra)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	var val any
	if err := json.Unmarshal(raw, &val); err == nil {
		if m, ok := val.(map[string]any); ok && len(m) == 0 {
			return nil
		}
		if canon, err := json.Marshal(val); err == nil {
			return canon
		}
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err == nil {
		return compact.Bytes()
	}
	return raw
}

func subscriptionDiffers(a, b config.Proxy) bool {
	if a.Sub == nil || b.Sub == nil {
		return a.Sub != b.Sub
	}
	return a.Sub.Sealed != b.Sub.Sealed || a.Sub.Host != b.Sub.Host
}

func diffRules(old, next []config.Rule, add func(string, ...any)) {
	oldByKey := make(map[string]config.Rule, len(old))
	for _, r := range old {
		oldByKey[strings.ToLower(r.Process)] = r
	}
	nextByKey := make(map[string]config.Rule, len(next))
	for _, r := range next {
		nextByKey[strings.ToLower(r.Process)] = r
	}
	for _, key := range unionKeys(oldByKey, nextByKey) {
		prev, had := oldByKey[key]
		cur, has := nextByKey[key]
		switch {
		case !had:
			add("правило %q добавлено (%s)", cur.Process, ruleRoute(cur))
			continue
		case !has:
			add("правило %q удалено", prev.Process)
			continue
		}
		if prev.Action != cur.Action || prev.Proxy != cur.Proxy {
			add("правило %q: маршрут %s → %s", prev.Process, ruleRoute(prev), ruleRoute(cur))
		}
		if ruleEnabled(prev) != ruleEnabled(cur) {
			add("правило %q: %s", prev.Process, map[bool]string{true: "включено", false: "выключено"}[ruleEnabled(cur)])
		}
		if prev.Group != cur.Group {
			add("правило %q: группа %q → %q", prev.Process, prev.Group, cur.Group)
		}
		if ruleBool(prev.Children) != ruleBool(cur.Children) {
			add("правило %q: дочерние процессы %t → %t", prev.Process, ruleBool(prev.Children), ruleBool(cur.Children))
		}
		if ruleBool(prev.KillSwitch) != ruleBool(cur.KillSwitch) {
			add("правило %q: kill switch %t → %t", prev.Process, ruleBool(prev.KillSwitch), ruleBool(cur.KillSwitch))
		}
		if prev.TCPOnly != cur.TCPOnly {
			add("правило %q: только TCP %t → %t", prev.Process, prev.TCPOnly, cur.TCPOnly)
		}
		if len(prev.Companions) != len(cur.Companions) {
			add("правило %q: связанных процессов %d → %d", prev.Process, len(prev.Companions), len(cur.Companions))
		}
		if len(prev.ExcludeCompanions) != len(cur.ExcludeCompanions) {
			add("правило %q: исключений %d → %d", prev.Process, len(prev.ExcludeCompanions), len(cur.ExcludeCompanions))
		}
	}
}

func ruleRoute(r config.Rule) string {
	if r.Action == "proxy" {
		return "proxy:" + r.Proxy
	}
	return r.Action
}

func ruleEnabled(r config.Rule) bool { return r.Enabled == nil || *r.Enabled }

func ruleBool(v *bool) bool { return v != nil && *v }

func diffGroups(old, next []config.Group, add func(string, ...any)) {
	oldByName := make(map[string]config.Group, len(old))
	for _, g := range old {
		oldByName[g.Name] = g
	}
	nextByName := make(map[string]config.Group, len(next))
	for _, g := range next {
		nextByName[g.Name] = g
	}
	for _, name := range unionKeys(oldByName, nextByName) {
		prev, had := oldByName[name]
		cur, has := nextByName[name]
		switch {
		case !had:
			add("группа %q добавлена", name)
			continue
		case !has:
			add("группа %q удалена", name)
			continue
		}
		if prev.IsEnabled() != cur.IsEnabled() {
			add("группа %q: %s", name, map[bool]string{true: "включена", false: "выключена"}[cur.IsEnabled()])
		}
		if prev.Action != cur.Action || prev.Proxy != cur.Proxy {
			add("группа %q: маршрут %s → %s", name, groupRoute(prev), groupRoute(cur))
		}
	}
}

func groupRoute(g config.Group) string {
	if g.Action == "proxy" {
		return "proxy:" + g.Proxy
	}
	return g.Action
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameStringMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// unionKeys returns the sorted union of the keys of two maps.
func unionKeys[V any](a, b map[string]V) []string {
	keys := make([]string, 0, len(a)+len(b))
	seen := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	for k := range b {
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (c *controller) syncBridges(cfg *config.Config) error {
	_, err := c.syncBridgesWired(cfg)
	return err
}

func (c *controller) syncBridgesWired(cfg *config.Config) (*config.Config, error) {
	if c == nil || c.bridges == nil || cfg == nil {
		return cfg, nil
	}
	cp := cloneCfg(cfg)
	c.mu.Lock()
	before := map[string]vless.Status{}
	for k, v := range c.bridgeSt {
		before[k] = v
	}
	logs := c.logs
	c.mu.Unlock()
	st, err := rt.WireVLESSWithObserver(c.baseCtx(), c.bridges, cp, c.handleRUTraffic)
	if st == nil {
		st = map[string]vless.Status{}
	}
	c.mu.Lock()
	c.bridgeSt = st
	c.mu.Unlock()
	if !reflect.DeepEqual(before, st) {
		c.notifyState()
	}
	for name, s := range st {
		prev := before[name]
		if s.Err != "" && s.Err != prev.Err {
			if logs != nil {
				logs.Add(logbuf.Event{Process: "ashgate", Proto: "TCP", Via: name, Status: "error", Error: s.Err})
			}
			continue
		}
		if s.Up && s.Published != "" && s.Published != prev.Published && logs != nil {
			logs.Add(logbuf.Event{Process: "ashgate", Proto: "TCP", Dest: s.Published, Via: name, Status: "open"})
		}
	}
	return cp, err
}

const maxFallbackRUKeys = 512

type ruFallbackStats struct {
	protectedCount  int64
	viaProxyTotal   int64
	viaProxyByProc  map[string]int64
	viaProxyByProxy map[string]int64
	lastLeak        *engine.RULeakSample
}

func (s *ruFallbackStats) record(ev vless.RUTrafficEvent, now time.Time) {
	if !ev.ViaProxy {
		s.protectedCount++
		return
	}
	s.viaProxyTotal++
	if ev.Inbound != "" {
		if s.viaProxyByProc == nil {
			s.viaProxyByProc = make(map[string]int64, 8)
		}
		if _, exists := s.viaProxyByProc[ev.Inbound]; exists || len(s.viaProxyByProc) < maxFallbackRUKeys {
			s.viaProxyByProc[ev.Inbound]++
		}
	}
	if ev.Proxy != "" {
		if s.viaProxyByProxy == nil {
			s.viaProxyByProxy = make(map[string]int64, 4)
		}
		if _, exists := s.viaProxyByProxy[ev.Proxy]; exists || len(s.viaProxyByProxy) < maxFallbackRUKeys {
			s.viaProxyByProxy[ev.Proxy]++
		}
	}
	s.lastLeak = &engine.RULeakSample{
		Process: ev.Inbound,
		Dest:    ev.Dest,
		Domain:  ev.Domain,
		Proxy:   ev.Proxy,
		Reason:  ev.Reason,
		Time:    now,
	}
}

func (s *ruFallbackStats) snapshot() engine.RUStats {
	out := engine.RUStats{
		ProtectedCount: s.protectedCount,
		ViaProxyTotal:  s.viaProxyTotal,
	}
	if len(s.viaProxyByProc) > 0 {
		out.ViaProxyByProc = make(map[string]int64, len(s.viaProxyByProc))
		for k, v := range s.viaProxyByProc {
			out.ViaProxyByProc[k] = v
		}
	}
	if len(s.viaProxyByProxy) > 0 {
		out.ViaProxyByProxy = make(map[string]int64, len(s.viaProxyByProxy))
		for k, v := range s.viaProxyByProxy {
			out.ViaProxyByProxy[k] = v
		}
	}
	if s.lastLeak != nil {
		cp := *s.lastLeak
		out.LastLeak = &cp
	}
	return out
}

func mergeRUStats(a, b engine.RUStats) engine.RUStats {
	out := engine.RUStats{
		ProtectedCount:   a.ProtectedCount + b.ProtectedCount,
		ViaProxyTotal:    a.ViaProxyTotal + b.ViaProxyTotal,
		YandexDoHBlocked: a.YandexDoHBlocked || b.YandexDoHBlocked,
	}
	out.ViaProxyByProc = mergeCountMaps(a.ViaProxyByProc, b.ViaProxyByProc)
	out.ViaProxyByProxy = mergeCountMaps(a.ViaProxyByProxy, b.ViaProxyByProxy)
	switch {
	case a.LastLeak != nil && b.LastLeak != nil:
		if !b.LastLeak.Time.Before(a.LastLeak.Time) {
			cp := *b.LastLeak
			out.LastLeak = &cp
		} else {
			cp := *a.LastLeak
			out.LastLeak = &cp
		}
	case a.LastLeak != nil:
		cp := *a.LastLeak
		out.LastLeak = &cp
	case b.LastLeak != nil:
		cp := *b.LastLeak
		out.LastLeak = &cp
	}
	return out
}

func mergeCountMaps(a, b map[string]int64) map[string]int64 {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make(map[string]int64, len(a)+len(b))
	for k, v := range a {
		out[k] += v
	}
	for k, v := range b {
		out[k] += v
	}
	return out
}

func (c *controller) handleRUTraffic(ev vless.RUTrafficEvent) {
	if c == nil {
		return
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess != nil && sess.Running() {
		if rt.ShouldForwardRUTraffic(ev) {
			sess.RecordExternalRUTraffic(ev.Inbound, ev.Dest, ev.Domain, ev.Proxy, ev.Reason, ev.ViaProxy)
		}
		return
	}
	c.recordFallbackRUTraffic(ev)
}

func (c *controller) recordFallbackRUTraffic(ev vless.RUTrafficEvent) {
	now := time.Now()
	c.mu.Lock()
	c.ruFallback.record(ev, now)
	logs := c.logs
	rl := c.ruRL
	c.mu.Unlock()

	if !ev.ViaProxy {
		return
	}
	if logging.Default() != nil {
		key := "ru_via_proxy|" + ev.Inbound + "|" + ev.Dest + "|" + ev.Domain + "|" + ev.Proxy + "|" + ev.Reason
		if rl == nil || rl.Record(key) {
			logging.Warn(c.baseCtx(), "routing", logging.EventRoutingRUViaProxy,
				"Russian IP or domain routed through a proxy",
				"process", ev.Inbound,
				"dest", ev.Dest,
				"domain_if_known", ev.Domain,
				"proxy", ev.Proxy,
				"reason", ev.Reason)
		}
	}
	if logs != nil {
		logs.Add(logbuf.Event{
			Process:    ev.Inbound,
			Proto:      "TCP",
			Dest:       ev.Dest,
			Domain:     ev.Domain,
			Via:        ev.Proxy,
			Status:     "open",
			RUViaProxy: true,
		})
	}
}

func (c *controller) applyAutostart(on bool) error {
	if c.hooks.setAutostart == nil {
		return errors.New("автозапуск недоступен в этом режиме")
	}
	if err := c.hooks.setAutostart(on); err != nil {
		return err
	}
	c.mu.Lock()
	c.auto = on
	c.autoAt = time.Now()
	c.mu.Unlock()
	c.notifyState()
	return nil
}

// draftForProbe readies a proxy the dialog has not saved. It never falls
// back to the saved proxy of that name: that would check something else.
func draftForProbe(p config.Proxy) (config.Proxy, error) {
	if p.Type == "" {
		p.Type = "socks5"
	}
	p.Sub = nil
	if p.Type == "vless" {
		if err := p.Prepare(); err != nil {
			return config.Proxy{}, err
		}
	}
	if strings.TrimSpace(p.Address) == "" {
		return config.Proxy{}, errors.New("Укажите адрес: хост:порт, например 127.0.0.1:1080")
	}
	return p, nil
}

func (c *controller) proxyForProbe(name string) (*config.Proxy, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A subscription is checked on its active server.
	got, ok := c.materializeLocked(cloneCfg(c.cfg)).ProxyByName(name)
	if !ok {
		return nil, errors.New("прокси не найден")
	}
	if got.Sub != nil && got.VLESS == nil {
		return nil, errors.New("Подписка: нет рабочих серверов")
	}
	c.beginProbeLocked(&got)
	return &got, nil
}

// The private copy of the target identifies this run, even when two checks
// use identical settings. Register it under the same lock as the lookup.
func (c *controller) beginProbeLocked(p *config.Proxy) {
	if c.probing == nil {
		c.probing = make(map[string]*config.Proxy)
	}
	c.probing[p.Name] = p
}

func (c *controller) forgetProbeLocked(name string) {
	delete(c.checks, name)
	delete(c.probing, name)
}

func sameProxy(a, b config.Proxy) bool {
	if a.Name != b.Name || a.Type != b.Type || a.Address != b.Address ||
		a.Username != b.Username || a.Password != b.Password || a.Link != b.Link ||
		a.SOCKSPort != b.SOCKSPort || a.LocalUser != b.LocalUser || a.LocalPass != b.LocalPass {
		return false
	}
	if subscriptionDiffers(a, b) {
		return false
	}
	if a.VLESS == nil || b.VLESS == nil {
		return a.VLESS == b.VLESS
	}
	av, bv := *a.VLESS, *b.VLESS
	av.Extra, bv.Extra = nil, nil
	return reflect.DeepEqual(av, bv) && bytes.Equal(canonicalExtraBytes(a.VLESS), canonicalExtraBytes(b.VLESS))
}

func (c *controller) probeOneCtx(ctx context.Context, p *config.Proxy) (probe.Report, bool) {
	rep := probeCheck(ctx, *p)
	c.mu.Lock()
	current := c.probing[p.Name] == p
	if current {
		delete(c.probing, p.Name)
		if c.checks == nil {
			c.checks = map[string]probe.Report{}
		}
		c.checks[p.Name] = rep
	}
	c.mu.Unlock()
	if current {
		c.notifyState()
	}
	return rep, current
}

func cloneCfg(cfg *config.Config) *config.Config {
	if cfg == nil {
		return config.Default()
	}
	return config.DeepCopy(cfg)
}

func eventViews(logs *logbuf.Buffer) []eventView {
	if logs == nil {
		return []eventView{}
	}
	all := logs.Recent(300)
	out := make([]eventView, 0, len(all))
	for i := len(all) - 1; i >= 0; i-- {
		out = append(out, eventToView(all[i]))
	}
	return out
}

// eventsToViews converts events newest first, matching eventViews and the
// Connections table order. The direct-traffic ring returns them oldest first.
func eventsToViews(evs []logbuf.Event) []eventView {
	out := make([]eventView, 0, len(evs))
	for i := len(evs) - 1; i >= 0; i-- {
		out = append(out, eventToView(evs[i]))
	}
	return out
}

func eventToView(e logbuf.Event) eventView {
	return eventView{
		Time:       e.Time.Format("15:04:05"),
		Process:    e.Process,
		PID:        e.PID,
		Proto:      e.Proto,
		Dest:       e.Dest,
		Domain:     e.Domain,
		Via:        e.Via,
		Status:     e.Status,
		BytesUp:    e.BytesUp,
		BytesDown:  e.BytesDown,
		Error:      e.Error,
		Parent:     e.Parent,
		Path:       e.Path,
		RUViaProxy: e.RUViaProxy,
		RUBypassed: e.RUBypassed,
	}
}

// directView is /api/direct: the programs bypassing the rules and the feed
// of their destinations.
type directView struct {
	Procs      []engine.DirectProc `json:"procs"`
	Events     []eventView         `json:"events"`
	EventsSame bool                `json:"eventsSame,omitempty"`
	Generation uint64              `json:"generation"`
}

func gen(logs *logbuf.Buffer) uint64 {
	if logs == nil {
		return 0
	}
	return logs.Generation()
}

func revealConfigDir(path string) error {
	if path == "" {
		return errors.New("путь к конфигу неизвестен")
	}
	dir := filepath.Dir(path)
	if runtime.GOOS != "windows" {
		return errors.New("папка открывается в Windows")
	}
	return startReaped(exec.Command(explorerExe(), dir))
}

// openInBrowser opens an https link in the default browser. Explorer hands
// it to the running desktop shell, so the browser does not inherit this
// process's administrator rights.
func openInBrowser(link string) error {
	if !strings.HasPrefix(link, "https://") {
		return errors.New("ссылка должна начинаться с https://")
	}
	if runtime.GOOS != "windows" {
		return errors.New("ссылка открывается в Windows")
	}
	return startReaped(exec.Command(explorerExe(), link))
}

// explorerExe is an absolute path: this process is elevated and must not
// run an explorer.exe found on PATH.
func explorerExe() string {
	return filepath.Join(windowsDir(), "explorer.exe")
}

// startReaped starts cmd and waits for it in the background so the process
// handle is released.
func startReaped(cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		defer logging.Recover(context.Background(), "gui.process-wait")
		_ = cmd.Wait()
	}()
	return nil
}

func ruConfig(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "svchost"):
		return "Не указывайте svchost.exe. Для системного DNS включите «Системный резолвер» в настройках."
	case strings.Contains(s, "unknown proxy"):
		return "В правиле указан прокси, которого нет в списке."
	case strings.Contains(s, "proxy is required"):
		return "Для действия «прокси» выберите сервер."
	case strings.Contains(s, "must be empty"):
		return "Для «напрямую» и «блокировать» поле прокси должно быть пустым."
	case strings.Contains(s, "duplicate group"):
		return "Группа с таким названием уже есть."
	case strings.Contains(s, "unknown group"):
		return "Правило ссылается на группу, которой нет."
	case strings.HasPrefix(s, "groups[") && strings.Contains(s, "invalid name"):
		return "Название группы: от 1 до 64 символов, без пробелов по краям."
	case strings.Contains(s, "duplicate"):
		return "Имя прокси уже занято."
	case strings.Contains(s, "invalid name"):
		return "Имя прокси: буквы, цифры, пробел, точка, _ или -, до 64 символов; начинается с буквы или цифры."
	case strings.HasPrefix(s, "proxies[") && strings.Contains(s, "] address:"):
		return "Адрес прокси: укажите хост и порт, например 127.0.0.1:1080."
	case strings.Contains(s, "type must be"):
		return "Тип прокси: SOCKS5, HTTP или VLESS."
	case strings.Contains(s, "Не удалось разобрать ссылку VLESS"):
		if i := strings.Index(s, "Не удалось разобрать ссылку VLESS"); i > 0 {
			return s[i:]
		}
		return s
	case strings.Contains(s, "extra") || strings.Contains(s, "xmux") || strings.Contains(s, "xPadding") || strings.Contains(s, "h2Params"):
		if strings.HasPrefix(s, "proxies[") {
			if _, rest, ok := strings.Cut(s, "]: "); ok {
				return rest
			}
		}
		return s
	case strings.Contains(s, "systemResolverProxy"):
		return "Прокси для DNS Windows нет в списке. Выберите другой или «Авто»."
	case strings.Contains(s, "matches every program"):
		return "Маска совпадает со всеми программами. Укажите имя или часть пути, например *\\Discord\\*.exe."
	case strings.Contains(s, "process is required"):
		return "Укажите процесс: имя файла или полный путь."
	case strings.Contains(s, "dns.servers is required"):
		return "Укажите хотя бы один DNS-сервер, например 1.1.1.1:53."
	case strings.HasPrefix(s, "directDomains["):
		bad := s
		if i := strings.Index(s, "invalid domain "); i >= 0 {
			bad = strings.Trim(s[i+len("invalid domain "):], `"`)
		}
		return "Исключения: «" + bad + "» — не домен. Пишите по одному домену в строке, например gosuslugi.ru."
	case strings.HasPrefix(s, "ruBypassExclude["):
		bad := s
		if i := strings.Index(s, "invalid domain, IP or CIDR "); i >= 0 {
			bad = strings.Trim(s[i+len("invalid domain, IP or CIDR "):], `"`)
		}
		return "Исключения защиты РФ: «" + bad + "» — не домен, IP или CIDR. Пишите по одной записи в строке, например example.ru или 77.88.8.8/32."
	case strings.HasPrefix(s, "dns server "):
		return "DNS-сервер указан неверно: нужен IP и порт, например 1.1.1.1:53."
	default:
		return s
	}
}

func readJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("не удалось прочитать запрос")
	}
	return nil
}

// readJSONLoose reads an optional JSON body: an empty body leaves dst at its
// zero value and unknown fields are ignored, so an older or newer page can
// still call the endpoint.
func readJSONLoose(r *http.Request, dst any) error {
	defer r.Body.Close()
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		return errors.New("не удалось прочитать запрос")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
}

// iconPath turns a rule's process field into an exe to take the icon from.
// A full path is used as is; a name or a mask ("telegram",
// `*\Discord\app-*\Discord.exe`) is looked up among running and installed
// programs. A full path that no longer exists (an update moved the exe) is
// looked up by its file name, and a bare name of a program that is neither
// running nor installed (curl.exe in System32) is searched on PATH.
func iconPath(proc string) string {
	return iconPathWithProcs(proc, nil)
}

func iconPathWithProcs(proc string, procs []rules.Process) string {
	proc = strings.Trim(strings.TrimSpace(proc), `"`)
	exact := rules.IsPath(proc) && !strings.ContainsAny(proc, "*?")
	if exact {
		if !process.IsLocalExePath(proc) {
			return ""
		}
		if fileExists(proc) {
			return proc
		}
	}
	match := proc
	if exact {
		match = rules.Base(proc)
	}
	if match == "" {
		return ""
	}
	one := rules.Compile([]config.Rule{{Process: match, Action: "direct"}})
	hit := func(name, path string) bool {
		return process.IsLocalExePath(path) && one.Match(rules.Process{Name: name, Path: path}).Action != ""
	}
	if len(procs) > 0 {
		for _, p := range procs {
			name := p.Name
			if name == "" {
				name = rules.Base(p.Path)
			}
			if hit(name, p.Path) {
				return p.Path
			}
		}
	}
	if apps, err := listRunning(); err == nil {
		for _, a := range apps {
			if hit(a.Name, a.Path) {
				return a.Path
			}
		}
	}
	for _, a := range listInstalled() {
		if hit(rules.Base(a.Path), a.Path) {
			return a.Path
		}
	}
	if !strings.ContainsAny(match, `*?\/`) {
		name := match
		if !strings.HasSuffix(strings.ToLower(name), ".exe") {
			name += ".exe"
		}
		if p, err := lookPath(name); err == nil && process.IsLocalExePath(p) {
			return p
		}
	}
	if exact {
		return proc
	}
	return ""
}

func fileExists(path string) bool {
	st, err := statFile(path)
	return err == nil && !st.IsDir()
}

// Indirections so tests can run without Windows process lists.
var (
	listRunning   = process.List
	listInstalled = process.InstalledApps
	lookPath      = exec.LookPath
	statFile      = os.Stat
	checkUpdate   = update.Check
	probeCheck    = probe.Check
)

// iconCache keeps app icons, and the names that have none, so redrawing the
// Apps tab does not scan every process again for each name or mask rule.
// Concurrent misses for the same key share one in-flight lookup (singleflight).
type iconCache struct {
	mu       sync.Mutex
	m        map[string]iconEntry
	inflight map[string]*iconCall
}

type iconCall struct {
	done chan struct{}
	png  []byte
	ok   bool
}

type iconEntry struct {
	png []byte
	at  time.Time
}

const (
	iconKeep = 30 * time.Minute // found icons
	iconMiss = 2 * time.Minute  // names without an icon; the app may be installed later
	iconMax  = 512
)

var icons = &iconCache{m: map[string]iconEntry{}}

func (c *iconCache) get(process string) ([]byte, bool) {
	return c.getWithProcs(process, nil)
}

func (c *iconCache) getWithProcs(process string, procs []rules.Process) ([]byte, bool) {
	key := strings.ToLower(strings.TrimSpace(process))
	c.mu.Lock()
	if e, ok := c.m[key]; ok {
		keep := iconMiss
		if e.png != nil {
			keep = iconKeep
		}
		if time.Since(e.at) < keep {
			c.mu.Unlock()
			return e.png, e.png != nil
		}
	}
	if call, busy := c.inflight[key]; busy {
		c.mu.Unlock()
		<-call.done
		return call.png, call.ok
	}
	call := &iconCall{done: make(chan struct{})}
	if c.inflight == nil {
		c.inflight = map[string]*iconCall{}
	}
	c.inflight[key] = call
	c.mu.Unlock()

	finished := false
	defer func() {
		if !finished {
			c.mu.Lock()
			delete(c.inflight, key)
			close(call.done)
			c.mu.Unlock()
		}
	}()

	png, err := iconPNG(iconPathWithProcs(process, procs))
	if err != nil || len(png) == 0 {
		png = nil
	}
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]iconEntry{}
	}
	if len(c.m) >= iconMax {
		clear(c.m)
	}
	c.m[key] = iconEntry{png: png, at: time.Now()}
	delete(c.inflight, key)
	call.png = png
	call.ok = png != nil
	close(call.done)
	finished = true
	c.mu.Unlock()
	return png, png != nil
}

var iconPNG = process.ExeIconPNG

// engineView is the config without window-only settings, for telling
// whether a save changes anything the engine uses.
func engineView(cfg *config.Config) [32]byte {
	cp := cloneCfg(cfg)
	cp.UI = config.UI{}
	cp.AllowLocalTests = false
	for i := range cp.Groups {
		cp.Groups[i].Collapsed = false
	}
	b, _ := json.Marshal(cp)
	sum := sha256.Sum256(b)
	clear(b)
	return sum
}

func maskProxySecrets(cfg *config.Config) {
	if cfg == nil {
		return
	}
	for i := range cfg.Proxies {
		p := &cfg.Proxies[i]
		if p.Password != "" {
			p.Password = config.MaskedSecret
		}
		if p.LocalPass != "" {
			p.LocalPass = config.MaskedSecret
		}
		if p.Link != "" {
			p.Link = config.MaskedSecret
		}
		if p.VLESS != nil {
			if p.VLESS.UUID != "" {
				p.VLESS.UUID = config.MaskedSecret
			}
			if p.VLESS.PublicKey != "" {
				p.VLESS.PublicKey = config.MaskedSecret
			}
			if p.VLESS.ShortID != "" {
				p.VLESS.ShortID = config.MaskedSecret
			}
		}
		if p.Sub != nil {
			s := *p.Sub
			s.Sealed = ""
			p.Sub = &s
		}
	}
}

func restoreProxySecretFields(dst *config.Proxy, src config.Proxy) {
	if dst.Password == config.MaskedSecret && src.Password != "" {
		dst.Password = src.Password
	}
	if dst.LocalPass == config.MaskedSecret && src.LocalPass != "" {
		dst.LocalPass = src.LocalPass
	}
	if dst.Link == config.MaskedSecret && src.Link != "" {
		dst.Link = src.Link
	}
	if dst.VLESS != nil && src.VLESS != nil {
		if dst.VLESS.UUID == config.MaskedSecret && src.VLESS.UUID != "" {
			dst.VLESS.UUID = src.VLESS.UUID
		}
		if dst.VLESS.PublicKey == config.MaskedSecret && src.VLESS.PublicKey != "" {
			dst.VLESS.PublicKey = src.VLESS.PublicKey
		}
		if dst.VLESS.ShortID == config.MaskedSecret && src.VLESS.ShortID != "" {
			dst.VLESS.ShortID = src.VLESS.ShortID
		}
	}
}

func restoreMaskedSecrets(next, old *config.Config, renamedProxies map[string]string) {
	if next == nil || old == nil {
		return
	}
	oldByName := make(map[string]config.Proxy, len(old.Proxies))
	for _, p := range old.Proxies {
		oldByName[p.Name] = p
	}
	for i := range next.Proxies {
		p := &next.Proxies[i]
		lookup := p.Name
		if renamedProxies != nil {
			if orig, has := renamedProxies[p.Name]; has && orig != "" {
				lookup = orig
			}
		}
		prev, ok := oldByName[lookup]
		if !ok {
			continue
		}
		restoreProxySecretFields(p, prev)
	}
}

func keepRenamedSubs(next, old *config.Config, renamedProxies map[string]string) {
	if next == nil || old == nil || len(renamedProxies) == 0 {
		return
	}
	for i := range next.Proxies {
		p := &next.Proxies[i]
		if p.Sub == nil {
			continue
		}
		if orig, ok := renamedProxies[p.Name]; ok && orig != "" {
			if o, ok := old.ProxyByName(orig); ok && o.Sub != nil {
				s := *o.Sub
				p.Sub = &s
			}
		}
	}
}

func (c *controller) restoreDraftProxySecrets(draft *config.Proxy, lookupName string) {
	if draft == nil {
		return
	}
	name := strings.TrimSpace(lookupName)
	if name == "" {
		name = draft.Name
	}
	if name == "" {
		return
	}
	c.mu.Lock()
	var (
		prev config.Proxy
		ok   bool
	)
	if c.cfg != nil {
		prev, ok = c.cfg.ProxyByName(name)
	}
	c.mu.Unlock()
	if !ok {
		return
	}
	if draft.VLESS != nil {
		v := *draft.VLESS
		draft.VLESS = &v
	}
	restoreProxySecretFields(draft, prev)
}

// testTokenAllowed defines the strict allow-list of endpoints reachable with
// the scoped local test token from test-api.json.
func testTokenAllowed(method, path string) bool {
	switch path {
	case "/api/state", "/api/ru/classify", "/api/diagnostics/compat", "/api/direct", "/api/events":
		return method == http.MethodGet
	case "/api/start", "/api/config", "/api/events/view", "/api/test/rules/rollback":
		return method == http.MethodPost
	default:
		return false
	}
}

// validateExportPath rejects UNC/network paths, device paths, relative paths,
// ".." traversal and symlinks before any filesystem call from the elevated
// process.
func validateExportPath(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if strings.HasPrefix(raw, `\\`) || strings.HasPrefix(raw, `//`) {
		return "", errors.New("экспорт в сетевые и системные пути запрещён")
	}
	for _, seg := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\\' || r == '/' }) {
		if seg == ".." {
			return "", errors.New("недопустимый путь экспорта")
		}
	}
	if runtime.GOOS == "windows" {
		if len(raw) < 3 || !((raw[0] >= 'A' && raw[0] <= 'Z') || (raw[0] >= 'a' && raw[0] <= 'z')) || raw[1] != ':' || (raw[2] != '\\' && raw[2] != '/') {
			return "", errors.New("укажите локальный путь на диске")
		}
	} else if !filepath.IsAbs(raw) {
		return "", errors.New("укажите абсолютный путь")
	}
	clean := filepath.Clean(raw)
	if !filepath.IsAbs(clean) || strings.HasPrefix(clean, `\\`) {
		return "", errors.New("недопустимый путь экспорта")
	}
	for cur := clean; ; {
		if fi, err := os.Lstat(cur); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return "", errors.New("экспорт по символической ссылке запрещён")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return clean, nil
}

func testTokenWeakensProtection(old, next *config.Config, owned map[string]testRuleOwnership) bool {
	if old == nil || next == nil {
		return false
	}
	if testTokenWeakensKillSwitch(old, next, owned) {
		return true
	}
	oldNorm := cloneCfg(old)
	oldNorm.ApplyDefaults()
	if oldNorm.RUProtectionEnabled() && !next.RUProtectionEnabled() {
		return true
	}
	if oldNorm.RUProtectPublishedEnabled() && !next.RUProtectPublishedEnabled() {
		return true
	}
	if oldNorm.DNS.SystemTunnel() && !next.DNS.SystemTunnel() {
		return true
	}
	if oldNorm.GlobalProxy != next.GlobalProxy || oldNorm.DNS.Mode != next.DNS.Mode || oldNorm.DNS.SystemResolverProxy != next.DNS.SystemResolverProxy || !slices.Equal(oldNorm.DNS.Servers, next.DNS.Servers) {
		return true
	}
	if !slices.Equal(oldNorm.DirectDomains, next.DirectDomains) {
		return true
	}
	if !slices.Equal(oldNorm.RUBypassExclude, next.RUBypassExclude) {
		return true
	}
	if !reflect.DeepEqual(oldNorm.Proxies, next.Proxies) {
		return true
	}
	if oldNorm.AllowLocalTests != next.AllowLocalTests {
		return true
	}
	return false
}

func testTokenWeakensKillSwitch(old, next *config.Config, owned map[string]testRuleOwnership) bool {
	if old == nil || next == nil {
		return false
	}
	if old.KillSwitch && !next.KillSwitch {
		return true
	}
	_, oldEffByKey := groupRulesByCanonicalKey(old.EffectiveRules())
	_, nextEffByKey := groupRulesByCanonicalKey(next.EffectiveRules())
	_, oldRawByKey := groupRulesByCanonicalKey(old.Rules)
	_, nextRawByKey := groupRulesByCanonicalKey(next.Rules)

	checked := make(map[string]bool)
	for _, r := range old.EffectiveRules() {
		if !r.IsEnabled() || r.Action != "proxy" || !r.RuleKillSwitch() {
			continue
		}
		k := canonicalRuleKey(r.Process)
		if checked[k] {
			continue
		}
		checked[k] = true

		if entry, isOwned := owned[k]; isOwned {
			if !entry.HadOriginal {
				continue
			}
			nextEff := nextEffByKey[k]
			stillProtected := len(nextEff) > 0
			for _, nr := range nextEff {
				if !nr.IsEnabled() || nr.Action != "proxy" || !nr.RuleKillSwitch() {
					stillProtected = false
					break
				}
			}
			if stillProtected {
				continue
			}
			if rulesSliceEqual(nextRawByKey[k], entry.Originals, true) {
				continue
			}
			return true
		}

		if !rulesSliceEqual(oldEffByKey[k], nextEffByKey[k], false) {
			return true
		}
		if !rulesSliceEqual(oldRawByKey[k], nextRawByKey[k], false) {
			return true
		}
	}
	return false
}

func (c *controller) revealProxySecret(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name  string `json:"name"`
		Field string `json:"field,omitempty"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	field := strings.TrimSpace(body.Field)
	if field == "" {
		field = "all"
	}
	switch field {
	case "all", "password", "localPass", "link", "uuid", "pbk", "sid":
	default:
		writeErr(w, errors.New("неизвестное поле секрета"))
		return
	}
	c.mu.Lock()
	var (
		p          config.Proxy
		bridgePass string
		ok         bool
	)
	if c.cfg != nil {
		p, ok = c.cfg.ProxyByName(body.Name)
		if ok {
			bridgePass = c.bridgeSt[p.Name].PubPass
		}
	}
	c.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "прокси не найден"})
		return
	}
	localPass := p.LocalPass
	if localPass == "" {
		localPass = bridgePass
	}
	logging.Info(r.Context(), "ui", "ui.secret.reveal", "proxy secret revealed", "proxy", p.Name, "field", field)
	var resp map[string]string
	switch field {
	case "all":
		resp = map[string]string{
			"name":      p.Name,
			"password":  p.Password,
			"localPass": localPass,
			"link":      p.Link,
		}
		if p.VLESS != nil {
			resp["uuid"] = p.VLESS.UUID
			resp["pbk"] = p.VLESS.PublicKey
			resp["sid"] = p.VLESS.ShortID
		}
	case "password":
		resp = map[string]string{"password": p.Password}
	case "localPass":
		resp = map[string]string{"localPass": localPass}
	case "link":
		resp = map[string]string{"link": p.Link}
	case "uuid":
		val := ""
		if p.VLESS != nil {
			val = p.VLESS.UUID
		}
		resp = map[string]string{"uuid": val}
	case "pbk":
		val := ""
		if p.VLESS != nil {
			val = p.VLESS.PublicKey
		}
		resp = map[string]string{"pbk": val}
	case "sid":
		val := ""
		if p.VLESS != nil {
			val = p.VLESS.ShortID
		}
		resp = map[string]string{"sid": val}
	}
	writeJSON(w, http.StatusOK, resp)
}

func selectSystemDNSProxy(cfg *config.Config) (config.Proxy, bool) {
	if cfg == nil || !cfg.DNS.SystemTunnel() {
		return config.Proxy{}, false
	}
	if cfg.DNS.SystemResolverProxy != "" {
		if p, ok := cfg.ProxyByName(cfg.DNS.SystemResolverProxy); ok {
			return p, true
		}
	}
	var first *config.Proxy
	for _, r := range cfg.EffectiveRules() {
		if !r.IsEnabled() || r.Action != "proxy" {
			continue
		}
		p, ok := cfg.ProxyByName(r.Proxy)
		if !ok {
			continue
		}
		if p.Type == "vless" {
			return p, true
		}
		if first == nil {
			cp := p
			first = &cp
		}
	}
	if first != nil {
		return *first, true
	}
	return config.Proxy{}, false
}
