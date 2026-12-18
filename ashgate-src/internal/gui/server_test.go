package gui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/engine"
	"ashgate/internal/killswitch"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/probe"
	"ashgate/internal/process"
	"ashgate/internal/rules"
	rt "ashgate/internal/runtime"
	"ashgate/internal/vless"
)

func TestWaitLimit(t *testing.T) {
	c := &controller{}
	const fallback = 8 * time.Second
	if got := c.waitLimit(fallback); got != fallback {
		t.Fatalf("no deadline: waitLimit = %v, want %v", got, fallback)
	}

	c.mu.Lock()
	c.shutdownDeadline = time.Now().Add(-time.Second)
	c.mu.Unlock()
	if got := c.waitLimit(fallback); got != 0 {
		t.Fatalf("past deadline: waitLimit = %v, want 0", got)
	}

	c.mu.Lock()
	c.shutdownDeadline = time.Now().Add(time.Second)
	c.mu.Unlock()
	if got := c.waitLimit(fallback); got < 900*time.Millisecond || got > 1100*time.Millisecond {
		t.Fatalf("1s deadline: waitLimit = %v, want about 1s", got)
	}

	c.mu.Lock()
	c.shutdownDeadline = time.Now().Add(20 * time.Second)
	c.mu.Unlock()
	if got := c.waitLimit(fallback); got != fallback {
		t.Fatalf("distant deadline: waitLimit = %v, want %v", got, fallback)
	}
}

// TestShutdownWithinBoundedByStartMu pins the session-end fix: a shutdown on
// the UI thread must not hang behind startMu. With startMu held, shutdownWithin
// returns near its budget, still marks the controller closed, and leaves the
// in-flight holder untouched.
func TestShutdownWithinBoundedByStartMu(t *testing.T) {
	c := &controller{}
	c.startMu.Lock()
	defer c.startMu.Unlock()

	start := time.Now()
	c.shutdownWithin(60 * time.Millisecond)
	elapsed := time.Since(start)
	if elapsed < 40*time.Millisecond || elapsed > 500*time.Millisecond {
		t.Fatalf("shutdownWithin took %v, want about 60ms", elapsed)
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if !closed {
		t.Fatal("controller was not marked closed")
	}
}

func TestControllerSavesBlockRule(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	logs, err := logbuf.New(8, "")
	if err != nil {
		t.Fatal(err)
	}
	c := newController(path, config.Default(), logs, hooks{})
	on := true
	next := config.Default()
	next.Rules = []config.Rule{{
		Enabled: &on,
		Process: "telemetry.exe",
		Action:  "block",
	}}
	if err := c.replace(next); err != nil {
		t.Fatal(err)
	}
	got, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Rules) != 1 || got.Rules[0].Action != "block" || got.Rules[0].Proxy != "" {
		t.Fatalf("%+v", got.Rules)
	}
	if got.Version != 1 {
		t.Fatalf("version %d", got.Version)
	}

	bad := config.Default()
	bad.Proxies = []config.Proxy{{Name: "local", Type: "socks5", Address: "127.0.0.1:1080"}}
	bad.Rules = []config.Rule{{Process: "telemetry.exe", Action: "block", Proxy: "local"}}
	err = c.replace(bad)
	if err == nil || !strings.Contains(err.Error(), "пустым") {
		t.Fatal(err)
	}
}

func TestUIShellServed(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	h := c.Handler()
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/", `id="app"`},
		{"/app.js", "Вставить ссылку"},
		{"/app.js", "Локальный SOCKS5-порт"},
		{"/app.js", "Экспорт логов"},
		{"/app.js", `data-act="log-level"`},
		{"/apps.js", "Блокировать"}, // the block route in the Apps tab
		{"/", `src="apps.js"`},
		{"/", `src="logbridge.js"`},
		{"/logbridge.js", "window.ashgateLog"},
		{"/apps.js", "Создать группу приложений"},
		{"/app.css", "#FF7A45"},
		{"/", `src="icons.js"`},
		{"/icons.js", "const FLUENT"},
		{"/logo.svg", "svg"},
	} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), tc.want) {
			t.Fatalf("%s: %d %q", tc.path, rr.Code, rr.Body.String()[:min(80, rr.Body.Len())])
		}
	}
}

// 0.7.3 removed the Home tab and the VLESS-for-Dolphin note on Proxies.
func TestUIHasNoHomeOrDolphinNote(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	h := c.Handler()
	for _, path := range []string{"/", "/app.js", "/apps.js"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		body := rr.Body.String()
		for _, gone := range []string{"Главная", "homeHTML", "VLESS для Dolphin"} {
			if strings.Contains(body, gone) {
				t.Fatalf("%s still has %q", path, gone)
			}
		}
	}
}

func TestParseVLESSAPI(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	h := c.Handler()
	const link = "vless://b7e2c1a0-4f3a-4c2b-9a11-111111111111@203.0.113.10:443?encryption=none&security=reality&type=xhttp&path=%2Fxhttp&mode=auto&sni=www.microsoft.com&fp=chrome&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=ab12#aeza-se"
	req := httptest.NewRequest(http.MethodPost, "/api/vless/parse", strings.NewReader(`{"link":"`+link+`"}`))
	req.Header.Set(tokenHeader, c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Host = "127.0.0.1:5000"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"network":"xhttp"`) || !strings.Contains(rr.Body.String(), "203.0.113.10:443") {
		t.Fatalf("%d %s", rr.Code, rr.Body.String())
	}
	bad := httptest.NewRequest(http.MethodPost, "/api/vless/parse", strings.NewReader(`{"link":"https://example"}`))
	bad.Header.Set(tokenHeader, c.token)
	bad.Header.Set("Content-Type", "application/json")
	bad.Host = "127.0.0.1:5000"
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, bad)
	if rr.Code == http.StatusOK || !strings.Contains(rr.Body.String(), "Не удалось разобрать ссылку VLESS") {
		t.Fatalf("%d %s", rr.Code, rr.Body.String())
	}
}

func TestAPIRequiresToken(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	h := c.Handler()
	for _, tc := range []struct {
		name  string
		host  string
		token string
		query string
		want  int
	}{
		{"no token", "127.0.0.1:5000", "", "", http.StatusForbidden},
		{"wrong token", "127.0.0.1:5000", "nope", "", http.StatusForbidden},
		{"rebinding host", "evil.example:5000", c.token, "", http.StatusForbidden},
		{"header", "127.0.0.1:5000", c.token, "", http.StatusOK},
		// Only the icon, an <img>, may carry the token in the URL.
		{"query", "127.0.0.1:5000", "", "?t=" + c.token, http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/state"+tc.query, nil)
		req.Host = tc.host
		if tc.token != "" {
			req.Header.Set(tokenHeader, tc.token)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != tc.want {
			t.Fatalf("%s: got %d want %d", tc.name, rr.Code, tc.want)
		}
	}
}

// The token in the URL, the Origin and the body type: what a page from
// elsewhere, holding the token or not, cannot get past.
func TestAPIAuthRules(t *testing.T) {
	oldPNG, oldRun, oldInst := iconPNG, listRunning, listInstalled
	defer func() { iconPNG, listRunning, listInstalled = oldPNG, oldRun, oldInst }()
	iconPNG = func(string) ([]byte, error) { return []byte("png"), nil }
	listRunning = func() ([]process.App, error) { return nil, nil }
	listInstalled = func() []process.Installed { return nil }
	icons = &iconCache{m: map[string]iconEntry{}}
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	h := c.Handler()
	const host = "127.0.0.1:5000"
	for _, tc := range []struct {
		name, method, path, token, origin, ctype, body string
		want                                           int
	}{
		{"icon with the token in the URL", "GET", `/api/icon?path=C:\a.exe&t=` + c.token, "", "", "", "", http.StatusOK},
		{"icon without a token", "GET", `/api/icon?path=C:\a.exe`, "", "", "", "", http.StatusForbidden},
		{"icon by POST with the token in the URL", "POST", "/api/icon?t=" + c.token, "", "", "application/json", "{}", http.StatusForbidden},
		{"start with the token in the URL", "POST", "/api/start?t=" + c.token, "", "", "application/json", "{}", http.StatusForbidden},
		{"log clear with the token in the URL", "POST", "/api/log/clear?t=" + c.token, "", "", "application/json", "{}", http.StatusForbidden},
		{"POST without a body type", "POST", "/api/log/clear", c.token, "", "", "{}", http.StatusUnsupportedMediaType},
		{"POST as a form", "POST", "/api/log/clear", c.token, "", "application/x-www-form-urlencoded", "a=b", http.StatusUnsupportedMediaType},
		{"POST as text", "POST", "/api/log/clear", c.token, "", "text/plain", "{}", http.StatusUnsupportedMediaType},
		{"POST as JSON", "POST", "/api/log/clear", c.token, "", "application/json; charset=utf-8", "{}", http.StatusOK},
		{"own origin", "POST", "/api/log/clear", c.token, "http://" + host, "application/json", "{}", http.StatusOK},
		{"foreign origin", "POST", "/api/log/clear", c.token, "https://evil.example", "application/json", "{}", http.StatusForbidden},
		{"null origin", "GET", "/api/state", c.token, "null", "", "", http.StatusForbidden},
		{"other port", "GET", "/api/state", c.token, "http://127.0.0.1:5001", "", "", http.StatusForbidden},
		{"GET needs no body type", "GET", "/api/state", c.token, "", "", "", http.StatusOK},
	} {
		var body io.Reader
		if tc.body != "" {
			body = strings.NewReader(tc.body)
		}
		req := httptest.NewRequest(tc.method, tc.path, body)
		req.Host = host
		if tc.token != "" {
			req.Header.Set(tokenHeader, tc.token)
		}
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.ctype != "" {
			req.Header.Set("Content-Type", tc.ctype)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != tc.want {
			t.Errorf("%s: got %d want %d (%s)", tc.name, rr.Code, tc.want, strings.TrimSpace(rr.Body.String()))
		}
	}
}

// apiPost calls a POST endpoint as the window does.
func apiPost(t *testing.T, c *controller, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Host = "127.0.0.1:5000"
	req.Header.Set(tokenHeader, c.token)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	c.Handler().ServeHTTP(rr, req)
	return rr.Code, rr.Body.String()
}

// A draft from the proxy dialog is checked as typed and not stored under
// the saved proxy's name; an empty address is an error, not the saved one.
func TestProbeDraftIsNotStored(t *testing.T) {
	old := probeCheck
	defer func() { probeCheck = old }()
	var checked []string
	probeCheck = func(_ context.Context, p config.Proxy) probe.Report {
		checked = append(checked, p.Address)
		return probe.Report{OK: true, Label: p.Address}
	}
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{{Name: "local", Type: "socks5", Address: "127.0.0.1:1080"}}
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	code, body := apiPost(t, c, "/api/probe", `{"proxy":{"name":"local","type":"socks5","address":"127.0.0.1:9999"}}`)
	if code != http.StatusOK || !strings.Contains(body, "127.0.0.1:9999") {
		t.Fatalf("draft probe: %d %s", code, body)
	}
	if _, ok := c.checks["local"]; ok {
		t.Fatal("a draft's result was stored under the saved proxy's name")
	}
	code, body = apiPost(t, c, "/api/probe", `{"proxy":{"name":"local","type":"socks5","address":""}}`)
	if code == http.StatusOK || !strings.Contains(body, "Укажите адрес") {
		t.Fatalf("empty draft: %d %s", code, body)
	}
	code, _ = apiPost(t, c, "/api/probe", `{"name":"local"}`)
	if code != http.StatusOK || c.checks["local"].Label != "127.0.0.1:1080" {
		t.Fatalf("named probe: %d %+v", code, c.checks["local"])
	}
	if len(checked) != 2 || checked[0] != "127.0.0.1:9999" || checked[1] != "127.0.0.1:1080" {
		t.Fatalf("checked %v", checked)
	}
}

// Results of deleted or renamed proxies go with the save.
func TestChecksPrunedOnSave(t *testing.T) {
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{{Name: "a", Type: "socks5", Address: "127.0.0.1:1080"}, {Name: "b", Type: "socks5", Address: "127.0.0.1:1081"}}
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	c.checks["a"] = probe.Report{OK: true}
	c.checks["b"] = probe.Report{OK: true}
	next := config.Default()
	next.Proxies = []config.Proxy{{Name: "a", Type: "socks5", Address: "127.0.0.1:1080"}, {Name: "c", Type: "socks5", Address: "127.0.0.1:1081"}}
	if err := c.replace(next); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.checks["b"]; ok || len(c.checks) != 1 {
		t.Fatalf("checks %v", c.checks)
	}
}

func TestProbeResultsFollowCurrentProxy(t *testing.T) {
	old := probeCheck
	defer func() { probeCheck = old }()
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{
		{Name: "target", Type: "socks5", Address: "first.invalid:1080"},
		{Name: "other", Type: "socks5", Address: "other.invalid:1080"},
	}
	edited := config.DeepCopy(cfg)
	edited.Proxies[0].Address = "second.invalid:1080"
	deleted := config.DeepCopy(cfg)
	deleted.Proxies = deleted.Proxies[1:]
	const single, batch = "/api/probe", "/api/probe-all"
	const body = `{"name":"target"}`
	for _, tc := range []struct {
		name, first, second string
		save                []*config.Config
	}{
		{"edit after check", batch, "", []*config.Config{edited}},
		{"edit during check", single, "", []*config.Config{edited}},
		{"delete during check", single, "", []*config.Config{deleted}},
		{"recreate during single", single, "", []*config.Config{deleted, cfg}},
		{"recreate during batch", batch, "", []*config.Config{deleted, cfg}},
		{"newer single", single, single, nil},
		{"single overtakes batch", batch, single, nil},
		{"batch overtakes single", single, batch, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newController(filepath.Join(t.TempDir(), "config.json"), config.DeepCopy(cfg), nil, hooks{})
			defer c.shutdown()
			started, release := make(chan struct{}), make(chan struct{})
			probeCheck = func(_ context.Context, p config.Proxy) probe.Report {
				if p.Name != "target" {
					return probe.Report{OK: true, Label: "unrelated"}
				}
				select {
				case <-started:
					return probe.Report{OK: true, Label: "new"}
				default:
					close(started)
					<-release
					return probe.Report{OK: true, Label: "old"}
				}
			}
			type probeResp struct {
				code int
				body string
			}
			done := make(chan probeResp, 1)
			go func() {
				code, respBody := apiPost(t, c, tc.first, body)
				done <- probeResp{code, respBody}
			}()
			var firstResp probeResp
			finish := sync.OnceFunc(func() {
				close(release)
				firstResp = <-done
				if firstResp.code != http.StatusOK {
					t.Errorf("first probe: HTTP %d", firstResp.code)
				}
			})
			defer finish()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("first probe did not start")
			}
			if tc.name == "edit after check" {
				finish()
				if got := c.snapshotFor(0, false).Checks["target"].Label; got != "old" {
					t.Fatalf("initial result = %q", got)
				}
			}
			for _, next := range tc.save {
				if err := c.replace(config.DeepCopy(next)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.second != "" {
				if code, _ := apiPost(t, c, tc.second, body); code != http.StatusOK {
					t.Fatalf("second probe: HTTP %d", code)
				}
			}
			finish()
			if tc.first == batch && tc.name != "edit after check" && strings.Contains(firstResp.body, `"old"`) {
				t.Errorf("stale batch response leaked old report: %s", firstResp.body)
			}
			checks := c.snapshotFor(0, false).Checks
			if got, ok := checks["target"]; ok != (tc.second != "") || ok && got.Label != "new" {
				t.Errorf("stale or missing result: %+v", checks)
			}
			if (tc.first == batch || tc.second == batch) && checks["other"].Label != "unrelated" {
				t.Errorf("unrelated result lost: %+v", checks)
			}
		})
	}
}

// Check all answers with the checks and leaves the one-shot notice alone.
func TestProbeAllKeepsNotice(t *testing.T) {
	old := probeCheck
	defer func() { probeCheck = old }()
	probeCheck = func(_ context.Context, p config.Proxy) probe.Report { return probe.Report{OK: true, Label: p.Name} }
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{{Name: "a", Type: "socks5", Address: "127.0.0.1:1080"}}
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	c.setNotice("старая служба удалена")
	code, body := apiPost(t, c, "/api/probe-all", `{}`)
	if code != http.StatusOK || !strings.Contains(body, `"a":`) {
		t.Fatalf("%d %s", code, body)
	}
	if st := c.snapshot(); st.Notice != "старая служба удалена" {
		t.Fatalf("notice %q", st.Notice)
	}
}

// A save the bridges or the engine did not fully take is still a save.
func TestSavedAnswer(t *testing.T) {
	got, err := savedAnswer(&applyWarning{msg: "порт занят"})
	m, ok := got.(map[string]any)
	if err != nil || !ok || m["warning"] != "порт занят" || m["ok"] != true {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := savedAnswer(errors.New("bad")); got != nil || err == nil {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := savedAnswer(nil); got != nil || err != nil {
		t.Fatalf("%v %v", got, err)
	}
}

// Autostart is read at the first state request and when the Settings page
// asks, never on a timer.
func TestAutostartReadOnDemand(t *testing.T) {
	var mu sync.Mutex
	reads := 0
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{autostart: func() (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		reads++
		return reads > 1, nil
	}})
	defer c.shutdown()
	count := func() int { mu.Lock(); defer mu.Unlock(); return reads }
	if st := c.snapshot(); st.Autostart {
		t.Fatalf("first read: %v", st.Autostart)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		done := !c.autoAt.IsZero() && !c.autoBusy
		c.mu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if count() != 1 {
		t.Fatalf("first read count = %d, want 1", count())
	}
	c.mu.Lock()
	c.autoAt = time.Now().Add(-time.Hour)
	c.mu.Unlock()
	c.snapshot()
	if count() != 1 {
		t.Fatal("autostart re-read by a plain poll")
	}
	c.askAuto()
	deadline = time.Now().Add(3 * time.Second)
	for !c.snapshot().Autostart && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !c.snapshot().Autostart || count() != 2 {
		t.Fatalf("asked read: %d", count())
	}
}

func TestStateSkipsUnchangedEvents(t *testing.T) {
	logs, _ := logbuf.New(8, "")
	logs.Add(logbuf.Event{Process: "curl.exe", Status: "open"})
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), logs, hooks{})
	g := logs.Generation()
	if st := c.snapshotSince(g); !st.EventsSame || st.Events != nil {
		t.Fatalf("same generation should skip events: %+v", st.EventsSame)
	}
	logs.Add(logbuf.Event{Process: "curl.exe", Status: "closed"})
	if st := c.snapshotSince(g); st.EventsSame || len(st.Events) != 2 {
		t.Fatalf("new generation should send events: same=%v n=%d", st.EventsSame, len(st.Events))
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestKillSwitchBlocksWhileStopped(t *testing.T) {
	dir := t.TempDir()
	b := &fakeKSBackend{}
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), b)
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{
		{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"},
		{Process: "nowhere", Action: "proxy", Proxy: "p"},
		{Process: `C:\Apps\direct.exe`, Action: "direct"},
	}
	c := &controller{path: filepath.Join(dir, "config.json"), cfg: cfg, checks: map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{}, hooks: hooks{firewall: fw}}
	c.syncKill()
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("blocked %v", got)
	}
	if v := c.ksSnapshot(true); len(v.Missing) != 1 || v.Missing[0] != "nowhere" {
		t.Fatalf("missing %+v", v)
	}
	c.cfg.KillSwitch = false
	c.syncKill()
	if got := fw.Blocked(); len(got) != 0 {
		t.Fatalf("switch off left %v", got)
	}
}

func TestIconPathResolvesNamesAndMasks(t *testing.T) {
	oldRun, oldInst := listRunning, listInstalled
	defer func() { listRunning, listInstalled = oldRun, oldInst }()
	listRunning = func() ([]process.App, error) {
		return []process.App{{Name: "Discord.exe", Path: `C:\U\Discord\app-1.0.9\Discord.exe`}}, nil
	}
	listInstalled = func() []process.Installed {
		return []process.Installed{{Name: "Telegram Desktop", Path: `C:\T\Telegram.exe`}}
	}
	for in, want := range map[string]string{
		`C:\X\a.exe`:                  `C:\X\a.exe`,
		"telegram":                    `C:\T\Telegram.exe`,
		`*\Discord\app-*\Discord.exe`: `C:\U\Discord\app-1.0.9\Discord.exe`,
		"nothere.exe":                 "",
	} {
		if got := iconPath(in); got != want {
			t.Fatalf("iconPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIconPathFallbacks(t *testing.T) {
	oldRun, oldInst, oldLook, oldStat := listRunning, listInstalled, lookPath, statFile
	defer func() { listRunning, listInstalled, lookPath, statFile = oldRun, oldInst, oldLook, oldStat }()
	listRunning = func() ([]process.App, error) { return nil, nil }
	listInstalled = func() []process.Installed {
		return []process.Installed{{Name: "Discord", Path: `C:\U\Discord\app-1.0.10\Discord.exe`}}
	}
	lookPath = func(name string) (string, error) {
		if strings.EqualFold(name, "curl.exe") {
			return `C:\Windows\System32\curl.exe`, nil
		}
		return "", errors.New("not found")
	}
	statFile = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	for in, want := range map[string]string{
		// The rule's path is gone after an update: found by file name.
		`C:\U\Discord\app-1.0.9\Discord.exe`: `C:\U\Discord\app-1.0.10\Discord.exe`,
		// Neither running nor installed: found on PATH.
		"curl":      `C:\Windows\System32\curl.exe`,
		"curl.exe":  `C:\Windows\System32\curl.exe`,
		`*\x\*.exe`: "",
	} {
		if got := iconPath(in); got != want {
			t.Fatalf("iconPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIconCacheRemembersMisses(t *testing.T) {
	oldPNG, oldRun, oldInst := iconPNG, listRunning, listInstalled
	defer func() { iconPNG, listRunning, listInstalled = oldPNG, oldRun, oldInst }()
	calls := 0
	iconPNG = func(string) ([]byte, error) { calls++; return nil, errors.New("no icon") }
	listRunning = func() ([]process.App, error) { return nil, nil }
	listInstalled = func() []process.Installed { return nil }
	icons = &iconCache{m: map[string]iconEntry{}}
	for i := 0; i < 5; i++ {
		if _, ok := icons.get("ghost.exe"); ok {
			t.Fatal("icon for a missing program")
		}
	}
	if calls != 1 {
		t.Fatalf("icon looked up %d times", calls)
	}
}

func TestUIOnlySaveSkipsEngine(t *testing.T) {
	a := config.Default()
	b := config.Default()
	b.UI.Theme = "light"
	b.Groups = nil
	if engineView(a) != engineView(b) {
		t.Fatal("theme change counted as an engine change")
	}
	b.KillSwitch = true
	if engineView(a) == engineView(b) {
		t.Fatal("kill switch change ignored")
	}
}

// TestStartDoesNotDeadlock guards against 0.7.1's freeze: start held the
// controller lock while lifting the kill-switch block, which takes it too.
func TestStartDoesNotDeadlock(t *testing.T) {
	dir := t.TempDir()
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
	c := newController(filepath.Join(dir, "config.json"), config.Default(), nil, hooks{
		firewall: fw,
		guard:    func(string) (func(), error) { return func() {}, nil },
	})
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		return &rt.Session{}, nil
	}
	done := make(chan error, 1)
	go func() { done <- c.start() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("start did not return: controller deadlocked")
	}
	snap := make(chan struct{})
	go func() { c.snapshot(); close(snap) }()
	select {
	case <-snap:
	case <-time.After(3 * time.Second):
		t.Fatal("state request hangs after start")
	}
	stopped := make(chan struct{})
	go func() { _ = c.stop(); _ = c.replace(config.Default()); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stop or save hangs after start")
	}
}

func TestAliveRules(t *testing.T) {
	procs := []rules.Process{
		{Name: "Discord.exe", Path: `C:\U\Discord\app-1.0.9\Discord.exe`},
		{Name: "curl.exe", Path: `C:\Windows\System32\curl.exe`},
	}
	got := aliveRules([]config.Rule{
		{Process: `*\Discord\app-*\Discord.exe`},
		{Process: "curl"},
		{Process: `"C:\T\Telegram.exe"`},
	}, procs)
	want := map[string]bool{`*\discord\app-*\discord.exe`: true, "curl": true, `c:\t\telegram.exe`: false}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%q = %v, want %v (%v)", k, got[k], v, got)
		}
	}
}

// The running-app scan opens every process; it must not run while the
// window is hidden in the tray.
func TestHiddenWindowSkipsAppScan(t *testing.T) {
	visible := false
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{visible: func() bool { return visible }})
	scheduled := func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.aliveBusy || !c.aliveAt.IsZero()
	}
	if st := c.snapshot(); !st.Hidden {
		t.Fatal("state should say hidden")
	}
	if scheduled() {
		t.Fatal("app scan started while hidden")
	}
	visible = true
	c.snapshot()
	if !scheduled() {
		t.Fatal("no app scan once visible")
	}
}

// While capturing, the kill-switch sync runs every 15 seconds; the guard's
// target file is rewritten only when the list changes.
func TestKillTargetsSavedOnlyOnChange(t *testing.T) {
	var writes int
	old := saveTargets
	saveTargets = func(string, []string) error { writes++; return nil }
	t.Cleanup(func() { saveTargets = old })
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	for _, paths := range [][]string{nil, nil, {`C:\a.exe`}, {`C:\a.exe`}, {`C:\a.exe`, `C:\b.exe`}, nil} {
		if err := c.saveTargetsLocked(paths); err != nil {
			t.Fatal(err)
		}
	}
	if writes != 4 {
		t.Fatalf("writes = %d, want 4", writes)
	}
}

// The name rule shown in the proxy dialog must match the server's message.
func TestProxyNameRuleMatchesUI(t *testing.T) {
	rr := httptest.NewRecorder()
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	c.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/app.js", nil))
	msg := ruConfig(errors.New(`proxies[0]: invalid name "x"`))
	if !strings.Contains(rr.Body.String(), `const NAME_RULE = "`+msg+`"`) {
		t.Fatalf("app.js NAME_RULE differs from %q", msg)
	}
}

// Proxy form errors come back in Russian with a prefix the dialog uses to
// show them under the right field.
func TestProxyFormErrors(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	for _, tc := range []struct {
		proxies []config.Proxy
		prefix  string
	}{
		{[]config.Proxy{{Name: "a/b", Type: "socks5", Address: "127.0.0.1:1080"}}, "Имя прокси:"},
		{[]config.Proxy{{Name: "a", Type: "socks5", Address: "127.0.0.1:1"}, {Name: "a", Type: "socks5", Address: "127.0.0.1:2"}}, "Имя прокси уже занято"},
		{[]config.Proxy{{Name: "a", Type: "socks5", Address: "127.0.0.1"}}, "Адрес прокси:"},
	} {
		cfg := config.Default()
		cfg.Proxies = tc.proxies
		err := c.replace(cfg)
		if err == nil || !strings.HasPrefix(err.Error(), tc.prefix) {
			t.Errorf("%v: got %v, want prefix %q", tc.proxies, err, tc.prefix)
		}
	}
}

// A Cyrillic name with a space saves, is referenced by a rule, and loads
// back unchanged.
func TestCyrillicProxyNameRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c := newController(path, config.Default(), nil, hooks{})
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{{Name: "Швеция 1", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: "curl.exe", Action: "proxy", Proxy: "Швеция 1"}}
	if err := c.replace(cfg); err != nil {
		t.Fatal(err)
	}
	got, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Proxies[0].Name != "Швеция 1" || got.Rules[0].Proxy != "Швеция 1" {
		t.Fatalf("%+v %+v", got.Proxies, got.Rules)
	}
}

func TestStopWaitsForInFlightStart(t *testing.T) {
	dir := t.TempDir()
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		bridges:  vless.NewManager(),
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
		hooks: hooks{
			firewall: fw,
			guard:    func(string) (func(), error) { return func() {}, nil },
		},
	}
	defer c.shutdown()

	entered := make(chan struct{})
	release := make(chan struct{})
	sessDone := make(chan struct{})
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() {
		stopOnce.Do(func() { close(sessDone) })
	}, sessDone)
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		close(entered)
		<-release
		return sess, nil
	}

	startErr := make(chan error, 1)
	go func() { startErr <- c.start() }()
	<-entered

	stopErr := make(chan error, 1)
	go func() { stopErr <- c.stop() }()

	// stop() must block behind startMu until start() finishes.
	select {
	case err := <-stopErr:
		t.Fatalf("stop returned early (%v) while start was in flight", err)
	case <-time.After(30 * time.Millisecond):
	}

	close(release)
	if err := <-startErr; err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := <-stopErr; err != nil {
		t.Fatalf("stop: %v", err)
	}
	if sess.Running() {
		t.Fatal("session still running after stop")
	}
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("kill switch blocked = %v, want app blocked after stop", got)
	}
}

func TestShutdownDuringInFlightStartNeverUnblocksKillSwitch(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var unblocksAfterEnter int
	var trackUnblocks bool
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{
		onClear: func() {
			mu.Lock()
			if trackUnblocks {
				unblocksAfterEnter++
			}
			mu.Unlock()
		},
	})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		bridges:  vless.NewManager(),
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
		hooks: hooks{
			firewall: fw,
			guard:    func(string) (func(), error) { return func() {}, nil },
		},
	}
	c.syncKill()
	if got := fw.Blocked(); len(got) != 1 {
		t.Fatalf("initial block = %v", got)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	sessDone := make(chan struct{})
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() {
		stopOnce.Do(func() { close(sessDone) })
	}, sessDone)
	var starts int
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		starts++
		close(entered)
		<-release
		return sess, nil
	}

	startErr := make(chan error, 1)
	go func() { startErr <- c.start() }()
	<-entered

	mu.Lock()
	trackUnblocks = true
	mu.Unlock()

	shutDone := make(chan struct{})
	go func() {
		c.shutdown()
		close(shutDone)
	}()
	time.Sleep(30 * time.Millisecond)
	close(release)

	if err := <-startErr; err == nil {
		t.Fatal("start succeeded after shutdown")
	}
	<-shutDone
	if sess.Running() {
		t.Fatal("in-flight session was left running after shutdown")
	}
	mu.Lock()
	gotUnblocks := unblocksAfterEnter
	mu.Unlock()
	if gotUnblocks != 0 {
		t.Fatalf("kill switch was unblocked %d times during shutdown", gotUnblocks)
	}
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("kill switch blocked = %v after shutdown", got)
	}
	if err := c.start(); err == nil || starts != 1 {
		t.Fatalf("late start after shutdown: err=%v starts=%d", err, starts)
	}
}

func TestConcurrentStopsKeepStoppingUntilDone(t *testing.T) {
	dir := t.TempDir()
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		bridges:  vless.NewManager(),
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
		hooks: hooks{
			firewall: fw,
			guard:    func(string) (func(), error) { return func() {}, nil },
		},
	}
	defer c.shutdown()

	stopCalled := make(chan struct{})
	allowDone := make(chan struct{})
	sessDone := make(chan struct{})
	var once sync.Once
	sess := rt.NewFakeSession(func() {
		once.Do(func() {
			close(stopCalled)
			go func() {
				<-allowDone
				close(sessDone)
			}()
		})
	}, sessDone)
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		return sess, nil
	}
	if err := c.start(); err != nil {
		t.Fatal(err)
	}

	err1 := make(chan error, 1)
	err2 := make(chan error, 1)
	go func() { err1 <- c.stop() }()
	go func() { err2 <- c.stop() }()

	<-stopCalled
	c.mu.Lock()
	stoppingMid := c.stopping
	c.mu.Unlock()
	if !stoppingMid {
		t.Fatal("c.stopping cleared while stop was still waiting for session")
	}

	// Neither stop() may return before sess.Done() closes.
	select {
	case err := <-err1:
		t.Fatalf("first stop returned early: %v", err)
	case err := <-err2:
		t.Fatalf("second stop returned early: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	close(allowDone)
	if err := <-err1; err != nil {
		t.Fatalf("stop 1: %v", err)
	}
	if err := <-err2; err != nil {
		t.Fatalf("stop 2: %v", err)
	}
	c.mu.Lock()
	stoppingAfter := c.stopping
	c.mu.Unlock()
	if stoppingAfter {
		t.Fatal("c.stopping remained true after stop completed")
	}
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("kill switch blocked = %v after stop", got)
	}
}

func TestStartReconcilesBridgeStatusAfterInitialFailure(t *testing.T) {
	dir := t.TempDir()
	// Bind an ephemeral loopback port to force the initial VLESS bridge start to fail.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	busyPort := ln.Addr().(*net.TCPAddr).Port
	const link = "vless://b7e2c1a0-4f3a-4c2b-9a11-111111111111@203.0.113.10:443?encryption=none&security=reality&type=xhttp&path=%2Fxhttp&mode=auto&sni=www.microsoft.com&fp=chrome&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=ab12#v1"
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{{
		Name:      "v1",
		Type:      "vless",
		Address:   "203.0.113.10:443",
		SOCKSPort: busyPort,
		Link:      link,
	}}
	c := newController(filepath.Join(dir, "config.json"), cfg, nil, hooks{})
	defer c.shutdown()

	c.mu.Lock()
	initialSt := c.bridgeSt["v1"]
	c.mu.Unlock()
	if initialSt.Up || initialSt.Err == "" {
		ln.Close()
		t.Fatalf("expected initial bridge failure on busy port %d, got %+v", busyPort, initialSt)
	}

	// Free the port so the bridge can bind when start() reconciles bridges.
	ln.Close()

	sessDone := make(chan struct{})
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() {
		stopOnce.Do(func() { close(sessDone) })
	}, sessDone)
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		return sess, nil
	}
	if err := c.start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	c.mu.Lock()
	afterSt := c.bridgeSt["v1"]
	c.mu.Unlock()
	if !afterSt.Up || afterSt.Err != "" || afterSt.SOCKS == "" {
		t.Fatalf("bridgeSt not reconciled by start(): %+v", afterSt)
	}
}

func TestStartAppliesConcurrentConfigSaveBeforeSyncKill(t *testing.T) {
	dir := t.TempDir()
	var orderMu sync.Mutex
	var events []string
	var appliedRule string

	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{
		onClear: func() {
			orderMu.Lock()
			events = append(events, "unblock")
			orderMu.Unlock()
		},
	})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\old.exe`, Action: "proxy", Proxy: "p"}}

	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		bridges:  vless.NewManager(),
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
		hooks: hooks{
			firewall: fw,
			guard:    func(string) (func(), error) { return func() {}, nil },
		},
	}
	defer c.shutdown()
	c.syncKill()

	entered := make(chan struct{})
	release := make(chan struct{})
	sessDone := make(chan struct{})
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() {
		stopOnce.Do(func() { close(sessDone) })
	}, sessDone)

	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		close(entered)
		<-release
		return sess, nil
	}
	c.applySession = func(_ *rt.Session, applied *config.Config) error {
		orderMu.Lock()
		events = append(events, "apply")
		if len(applied.Rules) > 0 {
			appliedRule = applied.Rules[0].Process
		}
		orderMu.Unlock()
		return nil
	}

	startErr := make(chan error, 1)
	go func() { startErr <- c.start() }()
	<-entered

	// Save a newer config while startSession is still running (before c.sess is set).
	next := config.Default()
	next.KillSwitch = true
	next.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	next.Rules = []config.Rule{{Process: `C:\Apps\new.exe`, Action: "proxy", Proxy: "p"}}
	if err := c.replace(next); err != nil {
		t.Fatalf("concurrent replace: %v", err)
	}

	close(release)
	if err := <-startErr; err != nil {
		t.Fatalf("start: %v", err)
	}

	orderMu.Lock()
	gotRule := appliedRule
	gotEvents := append([]string(nil), events...)
	orderMu.Unlock()
	if gotRule != `C:\Apps\new.exe` {
		t.Fatalf("applied rule = %q, want %q", gotRule, `C:\Apps\new.exe`)
	}
	applyIdx, unblockIdx := -1, -1
	for i, ev := range gotEvents {
		if ev == "apply" && applyIdx == -1 {
			applyIdx = i
		}
		if ev == "unblock" && unblockIdx == -1 {
			unblockIdx = i
		}
	}
	if applyIdx == -1 || unblockIdx == -1 || applyIdx > unblockIdx {
		t.Fatalf("expected apply before kill-switch unblock, got events %v", gotEvents)
	}
}

func TestStartAbortsWithoutUnblockingOnApplyError(t *testing.T) {
	dir := t.TempDir()
	var unblocks int
	fw := killswitch.NewWithBackend(filepath.Join(dir, "killswitch.json"), &fakeKSBackend{
		onClear: func() {
			unblocks++
		},
	})
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.Proxies = []config.Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p"}}

	c := &controller{
		path:     filepath.Join(dir, "config.json"),
		cfg:      cfg,
		checks:   map[string]probe.Report{},
		bridgeSt: map[string]vless.Status{},
		bridges:  vless.NewManager(),
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
		hooks: hooks{
			firewall: fw,
			guard:    func(string) (func(), error) { return func() {}, nil },
		},
	}
	defer c.shutdown()
	c.syncKill()
	unblocks = 0

	sessDone := make(chan struct{})
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() {
		stopOnce.Do(func() { close(sessDone) })
	}, sessDone)
	c.startSession = func(context.Context, *config.Config, *logbuf.Buffer, *vless.Manager) (*rt.Session, error) {
		return sess, nil
	}
	c.applySession = func(*rt.Session, *config.Config) error {
		// Simulate a concurrent ksLoop() tick while sess.Apply is in flight:
		// c.sess must not be published yet, so syncKill must keep the block up.
		c.syncKill()
		return errors.New("apply failed")
	}

	if err := c.start(); err == nil || !strings.Contains(err.Error(), "apply failed") {
		t.Fatalf("start err = %v, want apply failed", err)
	}
	c.mu.Lock()
	published := c.sess
	c.mu.Unlock()
	if published != nil {
		t.Fatal("failed session was published on controller")
	}
	if sess.Running() {
		t.Fatal("session still running after apply error")
	}
	if unblocks != 0 {
		t.Fatalf("kill switch unblocked %d times on apply error", unblocks)
	}
	if got := fw.Blocked(); len(got) != 1 || got[0] != `C:\Apps\app.exe` {
		t.Fatalf("kill switch blocked = %v after apply error", got)
	}
}

func TestIconAPIRejectsUNCAndNonExeWithoutStat(t *testing.T) {
	oldPNG, oldRun, oldInst, oldLook, oldStat := iconPNG, listRunning, listInstalled, lookPath, statFile
	defer func() {
		iconPNG, listRunning, listInstalled, lookPath, statFile = oldPNG, oldRun, oldInst, oldLook, oldStat
	}()

	var statCalls []string
	var pngCalls []string
	statFile = func(p string) (os.FileInfo, error) {
		statCalls = append(statCalls, p)
		return nil, os.ErrNotExist
	}
	iconPNG = func(p string) ([]byte, error) {
		pngCalls = append(pngCalls, p)
		if p == "" {
			return nil, errors.New("empty")
		}
		return []byte("png"), nil
	}
	listRunning = func() ([]process.App, error) {
		return []process.App{{Name: "evil.exe", Path: `\\127.0.0.1\share\evil.exe`}}, nil
	}
	listInstalled = func() []process.Installed { return nil }
	lookPath = func(string) (string, error) { return "", errors.New("not found") }
	icons = &iconCache{m: map[string]iconEntry{}}

	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	defer c.shutdown()
	h := c.Handler()

	for _, bad := range []string{
		`\\127.0.0.1\share\a.exe`,
		`//127.0.0.1/share/a.exe`,
		`\\?\UNC\127.0.0.1\share\a.exe`,
		`C:\Windows\notepad.txt`,
		`evil.exe`,
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/icon?path="+bad+"&t="+c.token, nil)
		req.Host = "127.0.0.1:5000"
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("path %q: got status %d, want 404", bad, rr.Code)
		}
	}
	if len(statCalls) != 0 {
		t.Fatalf("statFile was called for rejected paths: %v", statCalls)
	}
	for _, p := range pngCalls {
		if p != "" {
			t.Fatalf("iconPNG called with non-empty rejected path %q", p)
		}
	}
}

func TestRuleMasks(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{
		{Process: `C:\Users\u\AppData\Local\Discord\app-1.0.9187\Discord.exe`},
		{Process: `C:\Program Files\App\App.exe`},
		{Process: `*\Slack\app-*\slack.exe`},
		{Process: "curl"},
	}}
	got := ruleMasks(cfg)
	want := map[string]string{
		`c:\users\u\appdata\local\discord\app-1.0.9187\discord.exe`: `C:\Users\u\AppData\Local\Discord\app-*\Discord.exe`,
	}
	if len(got) != len(want) {
		t.Fatalf("ruleMasks = %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%q = %q, want %q", k, got[k], v)
		}
	}
	if ruleMasks(nil) != nil {
		t.Fatal("nil config must give no masks")
	}
}

func TestBrowseAnswersMask(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "app-1.0.9187", "Discord.exe")
	if err := os.MkdirAll(filepath.Dir(exe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := newController(filepath.Join(dir, "config.json"), config.Default(), nil, hooks{
		browse: func() (string, error) { return exe, nil },
	})
	body := strings.NewReader(`{}`)
	r := httptest.NewRequest(http.MethodPost, "/api/browse", body)
	w := httptest.NewRecorder()
	c.api(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var out map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["path"] != exe {
		t.Fatalf("path = %q", out["path"])
	}
	if want := filepath.Join(dir, "app-*", "Discord.exe"); out["mask"] != want {
		t.Fatalf("mask = %q, want %q", out["mask"], want)
	}
}

func TestCompanionCandidatesAPI(t *testing.T) {
	on := true
	const ruleProcess = `C:\Apps\MyApp\myapp.exe`
	cfg := config.Default()
	cfg.Rules = []config.Rule{{Enabled: &on, Process: ruleProcess, Action: "direct"}}
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	c.mu.Lock()
	c.aliveAt = time.Now() // no background process scan in the test
	c.liveProcs = []rules.Process{{Name: "helper.exe", Path: `C:\Other\myapp-tool\helper.exe`, PID: 42}}
	c.mu.Unlock()
	h := c.Handler()
	key := ruleKey(ruleProcess)

	req := httptest.NewRequest(http.MethodGet, "/api/companions/candidates?rule="+url.QueryEscape(key), nil)
	req.Host = "127.0.0.1:5000"
	req.Header.Set(tokenHeader, c.token)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body)
	}
	var got struct {
		Rule       string               `json:"rule"`
		Candidates []companionCandidate `json:"candidates"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Rule != key {
		t.Fatalf("rule = %q, want %q", got.Rule, key)
	}
	found := false
	for _, cand := range got.Candidates {
		if cand.Name == "helper.exe" && cand.Running {
			found = true
		}
	}
	if !found {
		t.Fatalf("helper.exe missing from %+v", got.Candidates)
	}

	missing := httptest.NewRequest(http.MethodGet, "/api/companions/candidates?rule=nope", nil)
	missing.Host = "127.0.0.1:5000"
	missing.Header.Set(tokenHeader, c.token)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, missing)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("unknown rule: %d", rr.Code)
	}

	postReq := httptest.NewRequest(http.MethodPost, "/api/companions/candidates?rule="+url.QueryEscape(key), strings.NewReader("{}"))
	postReq.Host = "127.0.0.1:5000"
	postReq.Header.Set(tokenHeader, c.token)
	postReq.Header.Set("Content-Type", "application/json")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, postReq)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST candidates: %d, want 405", rr.Code)
	}
}

func TestDirectAPI(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	req := httptest.NewRequest(http.MethodGet, "/api/direct", nil)
	req.Host = "127.0.0.1:5000"
	req.Header.Set(tokenHeader, c.token)
	rr := httptest.NewRecorder()
	c.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body)
	}
	var got struct {
		Procs      []json.RawMessage `json:"procs"`
		Events     []json.RawMessage `json:"events"`
		Generation uint64            `json:"generation"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Generation != 0 || len(got.Procs) != 0 || len(got.Events) != 0 {
		t.Fatalf("empty session answered %s", rr.Body)
	}
}

func TestDirectClearAPI(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	code, body := apiPost(t, c, "/api/direct/clear", "{}")
	if code != http.StatusOK || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("%d %s", code, body)
	}
}

func TestStateShowsRuleMembersAndDirectCount(t *testing.T) {
	const exe = `C:\LDPlayer\ldmutiplayer\dnmultiplayerex.exe`
	cfg := config.Default()
	cfg.Rules = []config.Rule{{Process: exe, Action: "direct", Companions: []string{`C:\LDPlayer\ldmutiplayer\Ld9BoxSVC.exe`}}}
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	c.mu.Lock()
	c.aliveAt = time.Now() // no background process scan in the test
	c.mu.Unlock()
	st := c.snapshot()
	list := st.RuleMembers[ruleKey(exe)]
	if len(list) != 1 || list[0].Name != "Ld9BoxSVC.exe" || list[0].Kind != "companion" {
		t.Fatalf("ruleMembers = %+v", st.RuleMembers)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"ruleMembers"`) {
		t.Fatalf("state has no ruleMembers: %s", raw)
	}
	// The badge is omitted while no program sends direct traffic.
	if strings.Contains(string(raw), `"directCount"`) {
		t.Fatalf("zero directCount should be omitted: %s", raw)
	}
}

// Changing a rule's companions must reach the engine: saving only window
// settings still skips Apply, but companions are not a window setting.
func TestEngineViewSeesCompanions(t *testing.T) {
	a := config.Default()
	a.Rules = []config.Rule{{Process: "app.exe", Companions: []string{"helper.exe"}}}
	b := config.Default()
	b.Rules = []config.Rule{{Process: "app.exe"}}
	if engineView(a) == engineView(b) {
		t.Fatal("companion change counted as a window-only change")
	}
}

// initTestLogging installs a process logger in a temp directory for the
// duration of one test. The level controller is shared, so the cleanup puts
// it back to the defaults.
func initTestLogging(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := logging.Init(logging.Options{Dir: dir, FlushInterval: 5 * time.Millisecond}); err != nil {
		t.Fatalf("logging.Init: %v", err)
	}
	// CI or a developer shell may export a level; these tests assert on INFO.
	logging.Levels().SetLevel(slog.LevelInfo)
	logging.Levels().SetComponents(nil)
	t.Cleanup(func() {
		logging.Levels().SetLevel(slog.LevelInfo)
		logging.Levels().SetComponents(nil)
		logging.Flush(5 * time.Second)
		_ = logging.Close()
	})
	return dir
}

// readLogRecords flushes the logger and decodes ashgate.jsonl.
func readLogRecords(t *testing.T, dir string) []map[string]any {
	t.Helper()
	logging.Flush(5 * time.Second)
	data, err := os.ReadFile(filepath.Join(dir, "ashgate.jsonl"))
	if err != nil {
		t.Fatalf("read ashgate.jsonl: %v", err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line: %v: %q", err, line)
		}
		out = append(out, rec)
	}
	return out
}

func findRecord(recs []map[string]any, event string) map[string]any {
	for _, rec := range recs {
		if rec["event"] == event {
			return rec
		}
	}
	return nil
}

// postWithOp is apiPost with the frontend operation header.
func postWithOp(t *testing.T, c *controller, path, body, opID string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Host = "127.0.0.1:5000"
	req.Header.Set(tokenHeader, c.token)
	req.Header.Set("Content-Type", "application/json")
	if opID != "" {
		req.Header.Set(opIDHeader, opID)
	}
	rr := httptest.NewRecorder()
	c.Handler().ServeHTTP(rr, req)
	return rr.Code, rr.Body.String()
}

// A UI batch lands as structured ui.* records, keeps the page's op_id and
// never writes the credentials the page sent.
func TestUILogEndpointWritesSanitizedEvents(t *testing.T) {
	dir := initTestLogging(t)
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	const body = `{"events":[{"event":"ui.button.click","level":"info","msg":"click password=hunter2",` +
		`"op_id":"abc123def456","target":"save","meta":{"password":"hunter2","uuid":"11111111-1111-1111-1111-111111111111"}}]}`
	code, resp := apiPost(t, c, "/api/log/ui", body)
	if code != http.StatusOK || !strings.Contains(resp, `"ok":true`) {
		t.Fatalf("ui log: %d %s", code, resp)
	}
	rec := findRecord(readLogRecords(t, dir), "ui.button.click")
	if rec == nil {
		t.Fatal("no ui.button.click record")
	}
	if got := rec["op_id"]; got != "abc123def456" {
		t.Fatalf("op_id %v", got)
	}
	raw, _ := json.Marshal(rec)
	for _, secret := range []string{"hunter2", "11111111-1111-1111-1111-111111111111"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("secret %q reached the log: %s", secret, raw)
		}
	}
}

// A malformed batch is still a 200: a page bug must not break the window.
func TestUILogEndpointAcceptsGarbage(t *testing.T) {
	initTestLogging(t)
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	code, resp := apiPost(t, c, "/api/log/ui", `{"events":`)
	if code != http.StatusOK || !strings.Contains(resp, `"ok":true`) {
		t.Fatalf("garbage batch: %d %s", code, resp)
	}
}

// The X-Ashgate-Op-ID header joins the page's action with the Go operation.
func TestOpIDHeaderCorrelatesConfigSave(t *testing.T) {
	dir := initTestLogging(t)
	path := filepath.Join(t.TempDir(), "config.json")
	c := newController(path, config.Default(), nil, hooks{})
	next := cloneCfg(config.Default())
	next.Rules = []config.Rule{{Process: "app.exe", Action: "direct"}}
	payload, err := json.Marshal(map[string]any{"config": next})
	if err != nil {
		t.Fatal(err)
	}
	code, resp := postWithOp(t, c, "/api/config", string(payload), "deadbeefcafe")
	if code != http.StatusOK {
		t.Fatalf("config save: %d %s", code, resp)
	}
	recs := readLogRecords(t, dir)
	if rec := findRecord(recs, "config.save.end"); rec == nil {
		t.Fatal("no config.save.end record")
	} else if rec["op_id"] != "deadbeefcafe" {
		t.Fatalf("config.save.end op_id %v", rec["op_id"])
	}
	if rec := findRecord(recs, "config.diff"); rec == nil || rec["op_id"] != "deadbeefcafe" {
		t.Fatalf("config.diff %v", rec)
	}
}

// The level endpoint changes the live controller and persists the level.
func TestLogLevelEndpointAppliesLiveAndPersists(t *testing.T) {
	dir := initTestLogging(t)
	path := filepath.Join(t.TempDir(), "config.json")
	c := newController(path, config.Default(), nil, hooks{})
	code, resp := apiPost(t, c, "/api/log/level", `{"level":"debug","components":{"routing":"warn"}}`)
	if code != http.StatusOK {
		t.Fatalf("log level: %d %s", code, resp)
	}
	if got := logging.Levels().Global(); got != slog.LevelDebug {
		t.Fatalf("global level %v", got)
	}
	if got := logging.Levels().ComponentLevel("routing"); got != slog.LevelWarn {
		t.Fatalf("routing level %v", got)
	}
	saved, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Log.Level != "debug" || saved.Log.Components["routing"] != "warn" {
		t.Fatalf("persisted log %+v", saved.Log)
	}
	// With DEBUG live, an event that defaults to DEBUG is written.
	if code, resp := apiPost(t, c, "/api/log/ui", `{"events":[{"event":"ui.tab.switch","msg":"tabs","op_id":"feedface1234"}]}`); code != http.StatusOK {
		t.Fatalf("ui log: %d %s", code, resp)
	}
	rec := findRecord(readLogRecords(t, dir), "ui.tab.switch")
	if rec == nil || rec["op_id"] != "feedface1234" {
		t.Fatalf("debug-level ui event %v", rec)
	}
	// An invalid level is refused and leaves the live level alone.
	if code, _ := apiPost(t, c, "/api/log/level", `{"level":"verbose"}`); code == http.StatusOK {
		t.Fatal("invalid level accepted")
	}
	if got := logging.Levels().Global(); got != slog.LevelDebug {
		t.Fatalf("invalid level changed it to %v", got)
	}
}

// Export reaches ExportLogsFunc and a cancelled save dialog is not an error.
func TestLogsExportEndpoint(t *testing.T) {
	initTestLogging(t)
	old := ExportLogsFunc
	defer func() { ExportLogsFunc = old }()
	path := filepath.Join(t.TempDir(), "config.json")

	var gotConfig, gotDest string
	ExportLogsFunc = func(_ context.Context, configPath, destPath string) (string, error) {
		gotConfig, gotDest = configPath, destPath
		if err := os.WriteFile(destPath, []byte("PK"), 0o600); err != nil {
			return "", err
		}
		return destPath, nil
	}
	c := newController(path, config.Default(), nil, hooks{})
	dest := filepath.Join(t.TempDir(), "diag.zip")
	body, _ := json.Marshal(map[string]any{"path": dest, "reveal": false})
	code, resp := apiPost(t, c, "/api/logs/export", string(body))
	if code != http.StatusOK || !strings.Contains(resp, "diag.zip") {
		t.Fatalf("export: %d %s", code, resp)
	}
	if gotConfig != path || gotDest != dest {
		t.Fatalf("ExportLogsFunc got config=%q dest=%q", gotConfig, gotDest)
	}
	if _, err := os.Stat(dest); err != nil {
		t.Fatalf("archive: %v", err)
	}

	called := false
	ExportLogsFunc = func(context.Context, string, string) (string, error) {
		called = true
		return "", nil
	}
	c2 := newController(path, config.Default(), nil, hooks{saveZip: func(string) (string, error) { return "", nil }})
	code, resp = apiPost(t, c2, "/api/logs/export", `{"prompt":true}`)
	if code != http.StatusOK || !strings.Contains(resp, `"cancelled":true`) {
		t.Fatalf("cancel: %d %s", code, resp)
	}
	if called {
		t.Fatal("ExportLogsFunc ran after the save dialog was cancelled")
	}
}

// The HTTP export path opens diag.export once and ends it with the archive
// path; diag.Export adds its own operation only when the context has none.
func TestExportLogsSingleOp(t *testing.T) {
	dir := initTestLogging(t)
	old := ExportLogsFunc
	defer func() { ExportLogsFunc = old }()
	ExportLogsFunc = func(ctx context.Context, _, destPath string) (string, error) {
		if logging.OpIDFrom(ctx) == "" {
			t.Error("ExportLogsFunc got a context without the GUI operation id")
		}
		if err := os.WriteFile(destPath, []byte("PK"), 0o600); err != nil {
			return "", err
		}
		return destPath, nil
	}
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	dest := filepath.Join(t.TempDir(), "diag.zip")
	body, _ := json.Marshal(map[string]any{"path": dest, "reveal": false})
	if code, resp := apiPost(t, c, "/api/logs/export", string(body)); code != http.StatusOK {
		t.Fatalf("export: %d %s", code, resp)
	}
	starts, ends := 0, 0
	for _, rec := range readLogRecords(t, dir) {
		switch rec["event"] {
		case "diag.export.start":
			starts++
		case "diag.export.end":
			ends++
			if rec["path"] != dest {
				t.Fatalf("diag.export.end path %v, want %q", rec["path"], dest)
			}
		}
	}
	if starts != 1 || ends != 1 {
		t.Fatalf("export wrote %d starts and %d ends, want 1 and 1", starts, ends)
	}
}

// The export click is emitted by the capture listener only, and the toggle
// meta key must not be "key", which the sanitizer masks as a secret.
func TestUIExportAndToggleStatic(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	rr := httptest.NewRecorder()
	c.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/app.js", nil))
	body := rr.Body.String()
	if strings.Contains(body, `uiLog("ui.button.click", "export logs"`) {
		t.Fatal("exportLogs logs a second ui.button.click outside the capture listener")
	}
	if got := strings.Count(body, `id === "export-logs"`); got != 1 {
		t.Fatalf("app.js has %d export click handlers, want 1", got)
	}
	if got := strings.Count(body, "exportLogs();"); got != 1 {
		t.Fatalf("app.js invokes exportLogs %d times, want 1", got)
	}
	// The capture listener already opened the click's operation; exportLogs
	// must not open a second one of its own.
	if i := strings.Index(body, "async function exportLogs() {"); i >= 0 {
		end := strings.Index(body[i:], "\n}")
		if end < 0 {
			end = len(body) - i
		}
		if strings.Contains(body[i:i+end], "uiBeginOp(") {
			t.Fatal("exportLogs opens its own operation; the capture listener already does")
		}
	} else {
		t.Fatal("app.js has no exportLogs function")
	}
	if strings.Contains(body, "meta: { key: key }") {
		t.Fatal(`ui.toggle.change still uses the masked meta key "key"`)
	}
	if !strings.Contains(body, "meta: { toggle: key }") {
		t.Fatal("ui.toggle.change does not carry meta.toggle")
	}
}

// A stored default resolver is "" (omitempty) while the UI sends "tunnel";
// saving the unchanged mode must not log a diff, but a real switch must.
func TestConfigDiffIgnoresDefaultSystemResolver(t *testing.T) {
	oldCfg := config.Default()
	oldCfg.DNS.SystemResolver = ""

	next := cloneCfg(oldCfg)
	next.DNS.SystemResolver = "tunnel"
	if changes := configDiffChanges(oldCfg, next); len(changes) != 0 {
		t.Fatalf("default resolver produced a diff: %v", changes)
	}

	direct := cloneCfg(oldCfg)
	direct.DNS.SystemResolver = "direct"
	joined := strings.Join(configDiffChanges(oldCfg, direct), "\n")
	if !strings.Contains(joined, "dns.systemResolver") {
		t.Fatalf("tunnel → direct produced no resolver diff: %q", joined)
	}
}

// config.diff names the changes without carrying any credential.
func TestConfigDiffRedactsSecrets(t *testing.T) {
	dir := initTestLogging(t)
	path := filepath.Join(t.TempDir(), "config.json")
	const (
		oldPass = "old-secret-pass"
		newPass = "new-secret-pass"
		oldUUID = "11111111-1111-1111-1111-111111111111"
		newUUID = "22222222-2222-2222-2222-222222222222"
	)
	oldCfg := config.Default()
	oldCfg.Proxies = []config.Proxy{
		{Name: "socks", Type: "socks5", Address: "203.0.113.10:1080", Username: "alice", Password: oldPass},
		{Name: "node", Type: "vless", Address: "203.0.113.20:443", VLESS: &vless.Params{UUID: oldUUID, Network: "tcp", Security: "none"}},
	}
	c := newController(path, oldCfg, nil, hooks{})
	next := cloneCfg(oldCfg)
	next.Proxies[0].Password = newPass
	next.Proxies[0].Address = "198.51.100.9:1080"
	next.Proxies[1].VLESS.UUID = newUUID
	next.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "socks"}}
	payload, err := json.Marshal(map[string]any{"config": next})
	if err != nil {
		t.Fatal(err)
	}
	code, resp := postWithOp(t, c, "/api/config", string(payload), "diffop123456")
	if code != http.StatusOK {
		t.Fatalf("config save: %d %s", code, resp)
	}
	rec := findRecord(readLogRecords(t, dir), "config.diff")
	if rec == nil {
		t.Fatal("no config.diff record")
	}
	raw, _ := json.Marshal(rec)
	for _, secret := range []string{oldPass, newPass, oldUUID, newUUID, "alice"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("secret %q reached config.diff: %s", secret, raw)
		}
	}
	changes, _ := json.Marshal(rec["changes"])
	text := string(changes)
	for _, want := range []string{"учётные данные", "ключи VLESS", "app.exe", "198.51.*.*"} {
		if !strings.Contains(text, want) {
			t.Fatalf("config.diff changes missing %q: %s", want, text)
		}
	}
}

func TestStateIncludesRUStatsAndRUPreset(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	defer c.shutdown()

	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	req.Host = "127.0.0.1:5000"
	req.Header.Set(tokenHeader, c.token)
	rr := httptest.NewRecorder()
	c.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
	}
	var got struct {
		RUStats  engine.RUStats `json:"ruStats"`
		RUPreset struct {
			Domains  int `json:"domains"`
			V4Ranges int `json:"v4Ranges"`
			V6Ranges int `json:"v6Ranges"`
		} `json:"ruPreset"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.RUPreset.Domains < 90 {
		t.Fatalf("ruPreset.domains = %d, want >= 90", got.RUPreset.Domains)
	}
	if got.RUPreset.V4Ranges <= 1000 {
		t.Fatalf("ruPreset.v4Ranges = %d, want > 1000", got.RUPreset.V4Ranges)
	}
	if got.RUPreset.V6Ranges <= 200 {
		t.Fatalf("ruPreset.v6Ranges = %d, want > 200", got.RUPreset.V6Ranges)
	}
	if got.RUStats.ProtectedCount != 0 || got.RUStats.ViaProxyTotal != 0 {
		t.Fatalf("initial ruStats = %+v, want zeroes", got.RUStats)
	}
}

func TestRUClassifyAPI(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	defer c.shutdown()
	h := c.Handler()

	for _, tc := range []struct {
		proc       string
		russianApp bool
		webView2   bool
		browser    bool
	}{
		{"yandex.exe", true, false, true},
		{"sberbank.exe", true, false, false},
		{"msedgewebview2.exe", true, true, false},
		{"chrome.exe", false, false, true},
		{"firefox.exe", false, false, true},
		{"discord.exe", false, false, false},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/ru/classify?process="+url.QueryEscape(tc.proc), nil)
		req.Host = "127.0.0.1:5000"
		req.Header.Set(tokenHeader, c.token)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", tc.proc, rr.Code, rr.Body.String())
		}
		var got ruClassifyView
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: unmarshal: %v", tc.proc, err)
		}
		if got.RussianApp != tc.russianApp || got.WebView2 != tc.webView2 || got.Browser != tc.browser {
			t.Fatalf("%s: got %+v, want russianApp=%v webView2=%v browser=%v",
				tc.proc, got, tc.russianApp, tc.webView2, tc.browser)
		}
	}

	postReq := httptest.NewRequest(http.MethodPost, "/api/ru/classify?process=chrome.exe", strings.NewReader("{}"))
	postReq.Host = "127.0.0.1:5000"
	postReq.Header.Set(tokenHeader, c.token)
	postReq.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, postReq)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/ru/classify: got %d, want 405", rr.Code)
	}
}

func TestRUClassifyAPIDomainAndIP(t *testing.T) {
	cfg := config.Default()
	cfg.RUBypassExclude = []string{"excluded.ru", "77.88.55.66"}
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	defer c.shutdown()
	h := c.Handler()

	call := func(query string) ruClassifyView {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/ru/classify?"+query, nil)
		req.Host = "127.0.0.1:5000"
		req.Header.Set(tokenHeader, c.token)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", query, rr.Code, rr.Body.String())
		}
		var got ruClassifyView
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: unmarshal: %v", query, err)
		}
		return got
	}

	// Process-only call omits domain/ip fields for backward compatibility.
	procOnly := call("process=chrome.exe")
	if procOnly.RussianDomain != nil || procOnly.RussianIP != nil || procOnly.ValidIP != nil {
		t.Fatalf("process-only call unexpectedly populated domain/ip fields: %+v", procOnly)
	}

	// Domain cases: RU TLDs, non-.ru RU CDNs, IDN, exclusions, foreign lookalikes.
	for _, tc := range []struct {
		domain   string
		ru       bool
		direct   bool
		excluded bool
	}{
		{"yandex.ru", true, true, false},
		{"госуслуги.рф", true, true, false},
		{"yastatic.net", true, true, false},
		{"userapi.com", true, true, false},
		{"mycdn.me", true, true, false},
		{"excluded.ru", true, false, true},
		{"mail.com", false, false, false},
		{"tele2.com", false, false, false},
		{"rbc.com", false, false, false},
		{"mts.com", false, false, false},
		{"beeline.com", false, false, false},
		{"example.com", false, false, false},
	} {
		got := call("domain=" + url.QueryEscape(tc.domain))
		if got.RussianDomain == nil || got.DirectDomain == nil || got.DomainExcluded == nil {
			t.Fatalf("domain=%s: missing domain fields in %+v", tc.domain, got)
		}
		if *got.RussianDomain != tc.ru || *got.DirectDomain != tc.direct || *got.DomainExcluded != tc.excluded {
			t.Fatalf("domain=%s: got ru=%v direct=%v excluded=%v, want ru=%v direct=%v excluded=%v",
				tc.domain, *got.RussianDomain, *got.DirectDomain, *got.DomainExcluded,
				tc.ru, tc.direct, tc.excluded)
		}
	}

	// IP cases: RU IPs, Yandex DNS, excluded RU IP, foreign IP, invalid IP.
	for _, tc := range []struct {
		ip       string
		valid    bool
		ru       bool
		excluded bool
		yandex   bool
	}{
		{"77.88.8.8", true, true, false, true},
		{"77.88.8.1", true, true, false, true},
		{"2a02:6b8::feed:0ff", true, true, false, true},
		{"77.88.55.66", true, true, true, false},
		{"1.1.1.1", true, false, false, false},
		{"8.8.8.8", true, false, false, false},
		{"not-an-ip", false, false, false, false},
	} {
		got := call("ip=" + url.QueryEscape(tc.ip))
		if got.ValidIP == nil || got.RussianIP == nil || got.IPExcluded == nil || got.YandexDNS == nil {
			t.Fatalf("ip=%s: missing ip fields in %+v", tc.ip, got)
		}
		if *got.ValidIP != tc.valid || *got.RussianIP != tc.ru || *got.IPExcluded != tc.excluded || *got.YandexDNS != tc.yandex {
			t.Fatalf("ip=%s: got valid=%v ru=%v excl=%v yandex=%v, want valid=%v ru=%v excl=%v yandex=%v",
				tc.ip, *got.ValidIP, *got.RussianIP, *got.IPExcluded, *got.YandexDNS,
				tc.valid, tc.ru, tc.excluded, tc.yandex)
		}
	}

	// Combined process + domain + ip query.
	comb := call("process=yandex.exe&domain=yastatic.net&ip=77.88.8.8")
	if !comb.RussianApp || !comb.Browser || comb.RussianDomain == nil || !*comb.RussianDomain ||
		comb.RussianIP == nil || !*comb.RussianIP || comb.YandexDNS == nil || !*comb.YandexDNS {
		t.Fatalf("combined query unexpected response: %+v", comb)
	}
}

func TestConfigRUProtectionRoundTripAndValidation(t *testing.T) {
	dir := initTestLogging(t)
	path := filepath.Join(t.TempDir(), "config.json")
	c := newController(path, config.Default(), nil, hooks{})
	defer c.shutdown()

	off := false
	next := config.Default()
	next.RUProtection = &off
	next.RUProtectPublished = &off
	next.RUBypassExclude = []string{"example.ru", "77.88.8.8"}

	payload, err := json.Marshal(map[string]any{"config": next})
	if err != nil {
		t.Fatal(err)
	}
	code, resp := postWithOp(t, c, "/api/config", string(payload), "rucfg123456")
	if code != http.StatusOK {
		t.Fatalf("save /api/config: %d %s", code, resp)
	}

	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.RUProtectionEnabled() {
		t.Fatal("RUProtectionEnabled() = true, want false")
	}
	if loaded.RUProtectPublishedEnabled() {
		t.Fatal("RUProtectPublishedEnabled() = true, want false")
	}
	if len(loaded.RUBypassExclude) != 2 || loaded.RUBypassExclude[0] != "example.ru" || loaded.RUBypassExclude[1] != "77.88.8.8" {
		t.Fatalf("RUBypassExclude = %v", loaded.RUBypassExclude)
	}

	rec := findRecord(readLogRecords(t, dir), "config.diff")
	if rec == nil {
		t.Fatal("no config.diff record")
	}
	changesRaw, _ := json.Marshal(rec["changes"])
	changesText := string(changesRaw)
	for _, want := range []string{"ruProtection: true → false", "ruProtectPublished: true → false", "ruBypassExclude: 0 → 2"} {
		if !strings.Contains(changesText, want) {
			t.Fatalf("config.diff missing %q: %s", want, changesText)
		}
	}

	bad := config.Default()
	bad.RUBypassExclude = []string{"not a valid entry!"}
	badPayload, _ := json.Marshal(map[string]any{"config": bad})
	code, resp = apiPost(t, c, "/api/config", string(badPayload))
	if code == http.StatusOK || !strings.Contains(resp, "Исключения защиты РФ:") || !strings.Contains(resp, "не домен, IP или CIDR") {
		t.Fatalf("invalid ruBypassExclude response: %d %s", code, resp)
	}
}

func TestHandleRUTrafficFallbackWhenStopped(t *testing.T) {
	dir := initTestLogging(t)
	logs, err := logbuf.New(16, "")
	if err != nil {
		t.Fatal(err)
	}
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), logs, hooks{})
	defer c.shutdown()

	c.handleRUTraffic(vless.RUTrafficEvent{
		Proxy:    "v1",
		Inbound:  "published",
		Dest:     "77.88.55.88:443",
		Domain:   "ya.ru",
		ViaProxy: true,
		Reason:   "published_unprotected",
	})
	c.handleRUTraffic(vless.RUTrafficEvent{
		Proxy:    "v1",
		Inbound:  "published-http",
		Dest:     "77.88.55.88:443",
		Domain:   "ya.ru",
		ViaProxy: false,
		Reason:   "ru_domain",
	})

	st := c.snapshot()
	if st.RUStats.ViaProxyTotal != 1 || st.RUStats.ProtectedCount != 1 {
		t.Fatalf("RUStats = %+v, want ViaProxyTotal=1 ProtectedCount=1", st.RUStats)
	}
	if st.RUStats.ViaProxyByProc["published"] != 1 || st.RUStats.ViaProxyByProxy["v1"] != 1 {
		t.Fatalf("RUStats maps = proc:%v proxy:%v", st.RUStats.ViaProxyByProc, st.RUStats.ViaProxyByProxy)
	}
	if st.RUStats.LastLeak == nil || st.RUStats.LastLeak.Domain != "ya.ru" || st.RUStats.LastLeak.Reason != "published_unprotected" {
		t.Fatalf("LastLeak = %+v", st.RUStats.LastLeak)
	}

	recent := logs.Recent(10)
	if len(recent) != 1 || !recent[0].RUViaProxy || recent[0].Process != "published" || recent[0].Domain != "ya.ru" || recent[0].Via != "v1" {
		t.Fatalf("logbuf events = %+v", recent)
	}
	if len(st.Events) != 1 || !st.Events[0].RUViaProxy || st.Events[0].Domain != "ya.ru" {
		t.Fatalf("stateView events = %+v", st.Events)
	}
	if ev := eventToView(logbuf.Event{Domain: "yastatic.net", RUBypassed: true}); !ev.RUBypassed || ev.Domain != "yastatic.net" {
		t.Fatalf("eventToView RUBypassed = %+v", ev)
	}

	rec := findRecord(readLogRecords(t, dir), logging.EventRoutingRUViaProxy)
	if rec == nil || rec["level"] != "WARN" || rec["proxy"] != "v1" || rec["reason"] != "published_unprotected" {
		t.Fatalf("structured log record = %+v", rec)
	}
}

func TestConfigRuleEditsDoNotRestartVLESSBridges(t *testing.T) {
	dir := initTestLogging(t)
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{
		{
			Name: "vless-a",
			Type: "vless",
			Link: "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?encryption=none&type=tcp#a",
		},
		{
			Name: "vless-b",
			Type: "vless",
			Link: "vless://22222222-2222-2222-2222-222222222222@127.0.0.1:444?encryption=none&type=tcp#b",
		},
	}
	cfg.Rules = []config.Rule{
		{Process: "alpha.exe", Action: "proxy", Proxy: "vless-a"},
	}
	logs, err := logbuf.New(64, "")
	if err != nil {
		t.Fatal(err)
	}
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, logs, hooks{})
	defer c.shutdown()

	if err := c.syncBridges(c.runtimeCfg()); err != nil {
		t.Fatalf("initial syncBridges: %v", err)
	}
	c.mu.Lock()
	sockA0 := c.bridgeSt["vless-a"].SOCKS
	sockB0 := c.bridgeSt["vless-b"].SOCKS
	c.mu.Unlock()
	if sockA0 == "" || sockB0 == "" {
		t.Fatalf("initial bridges not up: a=%q b=%q", sockA0, sockB0)
	}

	// Add a rule pointing to vless-b, reorder rules, and toggle allowLocalTests.
	next := cloneCfg(cfg)
	next.AllowLocalTests = true
	next.Rules = []config.Rule{
		{Process: "stress_client.exe", Action: "proxy", Proxy: "vless-b"},
		{Process: "alpha.exe", Action: "proxy", Proxy: "vless-a"},
	}
	payload, _ := json.Marshal(map[string]any{"config": next})
	code, resp := apiPost(t, c, "/api/config", string(payload))
	if code != http.StatusOK {
		t.Fatalf("POST /api/config (add rule): %d %s", code, resp)
	}

	// Edit/remove rule again.
	next2 := cloneCfg(next)
	next2.Rules = []config.Rule{
		{Process: "alpha.exe", Action: "proxy", Proxy: "vless-a"},
	}
	payload2, _ := json.Marshal(map[string]any{"config": next2})
	code, resp = apiPost(t, c, "/api/config", string(payload2))
	if code != http.StatusOK {
		t.Fatalf("POST /api/config (remove rule): %d %s", code, resp)
	}

	c.mu.Lock()
	sockA1 := c.bridgeSt["vless-a"].SOCKS
	sockB1 := c.bridgeSt["vless-b"].SOCKS
	c.mu.Unlock()
	if sockA1 != sockA0 || sockB1 != sockB0 {
		t.Fatalf("rule edits restarted VLESS bridges: a %q->%q, b %q->%q", sockA0, sockA1, sockB0, sockB1)
	}
	for _, rec := range readLogRecords(t, dir) {
		if rec["event"] == logging.EventVLESSBridgeStop || rec["event"] == logging.EventVLESSBridgeRestart {
			t.Fatalf("unexpected bridge stop/restart on rule edits: %+v", rec)
		}
	}
}

func TestConfigDiffTracksVLESSExtraWithoutLeaking(t *testing.T) {
	dir := initTestLogging(t)
	path := filepath.Join(t.TempDir(), "config.json")
	const (
		uuid          = "11111111-1111-1111-1111-111111111111"
		secretHeaderK = "X-Internal-Secret-Key"
		secretHeaderV = "secret-header-token-xyz987"
	)

	oldCfg := config.Default()
	oldCfg.Proxies = []config.Proxy{
		{
			Name:    "xhttp-node",
			Type:    "vless",
			Address: "203.0.113.20:443",
			VLESS: &vless.Params{
				UUID:     uuid,
				Network:  "xhttp",
				Security: "none",
				Extra:    json.RawMessage(`{"xmux":{"maxConcurrency":"8-16"},"headers":{"` + secretHeaderK + `":"` + secretHeaderV + `"}}`),
			},
		},
		{
			Name:    "empty-extra",
			Type:    "vless",
			Address: "203.0.113.21:443",
			VLESS: &vless.Params{
				UUID:     uuid,
				Network:  "xhttp",
				Security: "none",
			},
		},
	}

	// Formatting/key-order differences and nil vs empty/null must not produce diffs.
	sameCfg := cloneCfg(oldCfg)
	sameCfg.Proxies[0].VLESS.Extra = json.RawMessage("{\n  \"headers\": {\n    \"" + secretHeaderK + "\": \"" + secretHeaderV + "\"\n  },\n  \"xmux\": {\n    \"maxConcurrency\": \"8-16\"\n  }\n}")
	sameCfg.Proxies[1].VLESS.Extra = json.RawMessage(`{}`)
	if changes := configDiffChanges(oldCfg, sameCfg); len(changes) != 0 {
		t.Fatalf("canonical equal extra produced diff: %v", changes)
	}
	sameCfg.Proxies[1].VLESS.Extra = json.RawMessage(`null`)
	if changes := configDiffChanges(oldCfg, sameCfg); len(changes) != 0 {
		t.Fatalf("nil vs null extra produced diff: %v", changes)
	}

	// Semantic change in Extra must emit a redacted diff via /api/config.
	c := newController(path, oldCfg, nil, hooks{})
	defer c.shutdown()

	next := cloneCfg(oldCfg)
	next.Proxies[0].VLESS.Extra = json.RawMessage(`{"xmux":{"maxConcurrency":"4-8"},"headers":{"` + secretHeaderK + `":"new-secret-999"}}`)
	payload, err := json.Marshal(map[string]any{"config": next})
	if err != nil {
		t.Fatal(err)
	}
	code, resp := postWithOp(t, c, "/api/config", string(payload), "xhttpdiff123")
	if code != http.StatusOK {
		t.Fatalf("POST /api/config: %d %s", code, resp)
	}
	rec := findRecord(readLogRecords(t, dir), "config.diff")
	if rec == nil {
		t.Fatal("missing config.diff record")
	}
	raw, _ := json.Marshal(rec)
	for _, forbidden := range []string{secretHeaderK, secretHeaderV, "new-secret-999", "maxConcurrency", "4-8", "8-16"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("sensitive extra content %q leaked into config.diff: %s", forbidden, raw)
		}
	}
	wantMsg := `прокси "xhttp-node": параметры XHTTP (extra) изменены`
	changesBytes, _ := json.Marshal(rec["changes"])
	var changesList []string
	if err := json.Unmarshal(changesBytes, &changesList); err != nil {
		t.Fatalf("unmarshal changes %s: %v", changesBytes, err)
	}
	found := false
	for _, ch := range changesList {
		if ch == wantMsg {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("config.diff changes = %v, want %q", changesList, wantMsg)
	}
}

func TestAPIConfigVLESSExtraValidationAndPreservation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c := newController(path, config.Default(), nil, hooks{})
	defer c.shutdown()

	const uuid = "11111111-1111-1111-1111-111111111111"
	validCfg := config.Default()
	validCfg.Proxies = []config.Proxy{
		{
			Name:    "xhttp-custom",
			Type:    "vless",
			Address: "203.0.113.30:443",
			VLESS: &vless.Params{
				UUID:     uuid,
				Network:  "xhttp",
				Security: "none",
				Extra:    json.RawMessage(`{"xmux":{"maxConcurrency":"6-12","hKeepAlivePeriod":15},"xPaddingBytes":"150-300"}`),
			},
		},
		{
			Name:    "tcp-vision",
			Type:    "vless",
			Address: "203.0.113.31:443",
			VLESS: &vless.Params{
				UUID:     uuid,
				Network:  "tcp",
				Security: "none",
				Flow:     "xtls-rprx-vision",
				Extra:    json.RawMessage(`{"xmux":{"maxConcurrency":"8-16"}}`),
			},
		},
	}

	payload, err := json.Marshal(map[string]any{"config": validCfg})
	if err != nil {
		t.Fatal(err)
	}
	code, resp := apiPost(t, c, "/api/config", string(payload))
	if code != http.StatusOK {
		t.Fatalf("valid XHTTP extra rejected: %d %s", code, resp)
	}

	loaded, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if len(loaded.Proxies) != 2 {
		t.Fatalf("proxies len = %d, want 2", len(loaded.Proxies))
	}
	var gotExtra map[string]any
	if err := json.Unmarshal(loaded.Proxies[0].VLESS.Extra, &gotExtra); err != nil {
		t.Fatalf("unmarshal saved extra %q: %v", string(loaded.Proxies[0].VLESS.Extra), err)
	}
	if gotExtra["xPaddingBytes"] != "150-300" {
		t.Fatalf("saved xPaddingBytes = %v, want 150-300", gotExtra["xPaddingBytes"])
	}
	xmux, _ := gotExtra["xmux"].(map[string]any)
	if xmux["maxConcurrency"] != "6-12" || xmux["hKeepAlivePeriod"] != float64(15) {
		t.Fatalf("saved xmux = %#v", xmux)
	}
	if len(loaded.Proxies[1].VLESS.Extra) != 0 {
		t.Fatalf("non-XHTTP proxy kept Extra: %s", string(loaded.Proxies[1].VLESS.Extra))
	}

	// Disallowed extra keys must return HTTP 400 with a Russian error message.
	for _, tc := range []struct {
		name      string
		extraJSON string
		wantKey   string
	}{
		{
			name:      "non-null downloadSettings",
			extraJSON: `{"downloadSettings":{"address":"1.2.3.4"}}`,
			wantKey:   "downloadSettings",
		},
		{
			name:      "unknown key",
			extraJSON: `{"unknownBadKey":true}`,
			wantKey:   "unknownBadKey",
		},
		{
			name:      "server-only h2Params",
			extraJSON: `{"h2Params":{"keepAlive":true}}`,
			wantKey:   "h2Params",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badCfg := cloneCfg(validCfg)
			badCfg.Proxies[0].VLESS.Extra = json.RawMessage(tc.extraJSON)
			badPayload, _ := json.Marshal(map[string]any{"config": badCfg})
			code, resp := apiPost(t, c, "/api/config", string(badPayload))
			if code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s, got %d: %s", tc.name, code, resp)
			}
			var errObj struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal([]byte(resp), &errObj); err != nil {
				t.Fatalf("invalid error JSON %q: %v", resp, err)
			}
			if !strings.Contains(errObj.Error, tc.wantKey) {
				t.Fatalf("error %q does not mention %q", errObj.Error, tc.wantKey)
			}
			if strings.HasPrefix(errObj.Error, "proxies[") {
				t.Fatalf("raw proxies[i] prefix leaked to UI error: %q", errObj.Error)
			}
		})
	}
}

func TestStateMasksSecretsAndConfigRestoresWithRename(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	const (
		oldUUID = "11111111-1111-1111-1111-111111111111"
		oldPBK  = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
		oldSID  = "ab12"
		newUUID = "22222222-2222-2222-2222-222222222222"
	)
	oldLink := "vless://" + oldUUID + "@203.0.113.10:443?encryption=none&security=reality&type=xhttp&sni=www.microsoft.com&pbk=" + oldPBK + "&sid=" + oldSID + "#Old"
	newLink := "vless://" + newUUID + "@203.0.113.20:443?encryption=none&security=none&type=tcp#New"

	cfg := config.Default()
	cfg.Proxies = []config.Proxy{
		{
			Name:     "S5",
			Type:     "socks5",
			Address:  "127.0.0.1:1080",
			Username: "u1",
			Password: "p1",
		},
		{
			Name:     "S5NoPass",
			Type:     "socks5",
			Address:  "127.0.0.1:1081",
			Username: "u2",
		},
		{
			Name:      "VL",
			Type:      "vless",
			Address:   "203.0.113.10:443",
			Link:      oldLink,
			SOCKSPort: 10808,
			LocalUser: "lu",
			LocalPass: "lp",
			VLESS: &vless.Params{
				UUID:      oldUUID,
				Network:   "xhttp",
				Security:  "reality",
				SNI:       "www.microsoft.com",
				PublicKey: oldPBK,
				ShortID:   oldSID,
			},
		},
	}

	c := newController(path, cfg, nil, hooks{})
	defer c.shutdown()

	sv := c.snapshot()
	if sv.Config.Proxies[0].Password != config.MaskedSecret {
		t.Fatalf("S5 Password = %q, want MaskedSecret", sv.Config.Proxies[0].Password)
	}
	if sv.Config.Proxies[1].Password != "" {
		t.Fatalf("S5NoPass Password = %q, want empty", sv.Config.Proxies[1].Password)
	}
	vView := sv.Config.Proxies[2]
	if vView.Link != config.MaskedSecret || vView.LocalPass != config.MaskedSecret ||
		vView.VLESS.UUID != config.MaskedSecret || vView.VLESS.PublicKey != config.MaskedSecret || vView.VLESS.ShortID != config.MaskedSecret {
		t.Fatalf("VL masked fields wrong: %+v / %+v", vView, vView.VLESS)
	}

	// Rename VL -> VL-Renamed, edit address and extra, keep masked secrets.
	next := cloneCfg(sv.Config)
	next.Proxies[2].Name = "VL-Renamed"
	next.Proxies[2].Address = "203.0.113.11:443"
	next.Proxies[2].VLESS.Extra = json.RawMessage(`{"xPaddingBytes":"100-200"}`)
	payload, _ := json.Marshal(map[string]any{
		"config":         next,
		"renamedProxies": map[string]string{"VL-Renamed": "VL"},
	})
	code, resp := apiPost(t, c, "/api/config", string(payload))
	if code != http.StatusOK {
		t.Fatalf("rename + masked secrets save failed: %d %s", code, resp)
	}

	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	gotVL, ok := loaded.ProxyByName("VL-Renamed")
	if !ok {
		t.Fatal("VL-Renamed not saved")
	}
	if gotVL.Address != "203.0.113.11:443" || gotVL.LocalPass != "lp" || gotVL.Link != oldLink ||
		gotVL.VLESS.UUID != oldUUID || gotVL.VLESS.PublicKey != oldPBK || gotVL.VLESS.ShortID != oldSID {
		t.Fatalf("VL-Renamed restored secrets wrong: %+v / %+v", gotVL, gotVL.VLESS)
	}

	// Paste a brand-new Link and clear VLESS struct -> new values win.
	next2 := cloneCfg(c.snapshot().Config)
	next2.Proxies[2].Address = ""
	next2.Proxies[2].Link = newLink
	next2.Proxies[2].VLESS = nil
	payload2, _ := json.Marshal(map[string]any{"config": next2})
	code, resp = apiPost(t, c, "/api/config", string(payload2))
	if code != http.StatusOK {
		t.Fatalf("new link save failed: %d %s", code, resp)
	}
	loaded2, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	gotVL2, _ := loaded2.ProxyByName("VL-Renamed")
	if gotVL2.Link != newLink || gotVL2.VLESS.UUID != newUUID || gotVL2.Address != "203.0.113.20:443" {
		t.Fatalf("new link did not replace old VLESS: %+v / %+v", gotVL2, gotVL2.VLESS)
	}

	// MaskedSecret on a proxy with no matching old secret MUST be rejected.
	bad := cloneCfg(c.snapshot().Config)
	bad.Proxies = append(bad.Proxies, config.Proxy{
		Name:     "Bogus",
		Type:     "socks5",
		Address:  "127.0.0.1:9999",
		Username: "u",
		Password: config.MaskedSecret,
	})
	badPayload, _ := json.Marshal(map[string]any{"config": bad})
	code, resp = apiPost(t, c, "/api/config", string(badPayload))
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unmatched MaskedSecret, got %d (%s)", code, resp)
	}
	// Also reject MaskedSecret on a previously empty field.
	badEmpty := cloneCfg(c.snapshot().Config)
	badEmpty.Proxies[1].Password = config.MaskedSecret
	badEmptyPayload, _ := json.Marshal(map[string]any{"config": badEmpty})
	code, resp = apiPost(t, c, "/api/config", string(badEmptyPayload))
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for MaskedSecret on previously empty field, got %d (%s)", code, resp)
	}
}

func TestProxySecretRevealEndpoint(t *testing.T) {
	logDir := initTestLogging(t)
	const (
		s5Pass    = "s5-reveal-pass"
		localPass = "local-reveal-pass"
		vUUID     = "33333333-3333-3333-3333-333333333333"
		vPBK      = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
		vSID      = "ef56"
	)
	vLink := "vless://" + vUUID + "@203.0.113.50:443?encryption=none&security=reality&type=xhttp&sni=www.microsoft.com&pbk=" + vPBK + "&sid=" + vSID + "#Reveal"

	cfg := config.Default()
	cfg.AllowLocalTests = true
	cfg.Proxies = []config.Proxy{
		{Name: "S5", Type: "socks5", Address: "127.0.0.1:1080", Username: "u", Password: s5Pass},
		{
			Name: "VL", Type: "vless", Link: vLink, SOCKSPort: 10808, LocalUser: "lu", LocalPass: localPass,
			VLESS: &vless.Params{UUID: vUUID, Network: "xhttp", Security: "reality", SNI: "www.microsoft.com", PublicKey: vPBK, ShortID: vSID},
		},
	}

	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	defer c.shutdown()
	h := c.Handler()

	call := func(method, tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/proxy/secret", strings.NewReader(body))
		req.Host = "127.0.0.1:5000"
		if tok != "" {
			req.Header.Set(tokenHeader, tok)
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	if rr := call(http.MethodPost, "", `{"name":"S5"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("authNone: got %d want 403", rr.Code)
	}
	if rr := call(http.MethodPost, c.testToken, `{"name":"S5"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("authTest: got %d want 403", rr.Code)
	}
	if rr := call(http.MethodGet, c.token, ""); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: got %d want 405", rr.Code)
	}
	if rr := call(http.MethodPost, c.token, `{"name":"Missing"}`); rr.Code != http.StatusNotFound {
		t.Fatalf("missing proxy: got %d want 404", rr.Code)
	}
	if rr := call(http.MethodPost, c.token, `{"name":"S5","field":"bogus"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad field: got %d want 400", rr.Code)
	}

	// Reveal single field.
	rr := call(http.MethodPost, c.token, `{"name":"S5","field":"password"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("S5 password reveal: %d %s", rr.Code, rr.Body.String())
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	var got map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["password"] != s5Pass {
		t.Fatalf("password = %q, want %q", got["password"], s5Pass)
	}

	// Reveal all fields (empty field defaults to "all").
	rrAll := call(http.MethodPost, c.token, `{"name":"VL"}`)
	if rrAll.Code != http.StatusOK {
		t.Fatalf("VL all reveal: %d %s", rrAll.Code, rrAll.Body.String())
	}
	var gotAll map[string]string
	if err := json.Unmarshal(rrAll.Body.Bytes(), &gotAll); err != nil {
		t.Fatal(err)
	}
	if gotAll["localPass"] != localPass || gotAll["link"] != vLink || gotAll["uuid"] != vUUID || gotAll["pbk"] != vPBK || gotAll["sid"] != vSID {
		t.Fatalf("VL all mismatch: %+v", gotAll)
	}

	// Verify audit event logged at INFO and secret values NEVER logged.
	recs := readLogRecords(t, logDir)
	var auditRec map[string]any
	for _, r := range recs {
		if r["event"] == "ui.secret.reveal" {
			auditRec = r
			break
		}
	}
	if auditRec == nil {
		t.Fatal("missing ui.secret.reveal audit record")
	}
	if auditRec["level"] != "INFO" || auditRec["component"] != "ui" {
		t.Fatalf("unexpected audit metadata: %+v", auditRec)
	}
	logBytes, err := os.ReadFile(filepath.Join(logDir, "ashgate.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{s5Pass, localPass, vUUID, vPBK, vSID, vLink} {
		if strings.Contains(string(logBytes), secret) {
			t.Fatalf("ashgate.jsonl leaked revealed secret %q", secret)
		}
	}
}

func TestStateSystemDNSAndCompatEndpoint(t *testing.T) {
	cfg := config.Default()
	cfg.DNS.SystemResolver = "tunnel"
	cfg.Proxies = []config.Proxy{
		{Name: "v1", Type: "vless", Link: "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?encryption=none&type=tcp#v1"},
	}
	on := true
	cfg.Rules = []config.Rule{
		{Enabled: &on, Process: "app.exe", Action: "proxy", Proxy: "v1"},
	}

	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	defer c.shutdown()

	// Simulate a running session whose bridge has an error.
	sessDone := make(chan struct{})
	var stopOnce sync.Once
	sess := rt.NewFakeSession(func() {
		stopOnce.Do(func() { close(sessDone) })
	}, sessDone)
	c.startSession = func(_ context.Context, _ *config.Config, _ *logbuf.Buffer, _ *vless.Manager) (*rt.Session, error) {
		return sess, nil
	}
	c.applySession = func(_ *rt.Session, _ *config.Config) error { return nil }
	if err := c.start(); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.bridgeSt["v1"] = vless.Status{Err: "connect failed password=supersecret"}
	c.mu.Unlock()

	sv := c.snapshot()
	if !sv.SystemDNS.Enabled || !sv.SystemDNS.Degraded || sv.SystemDNS.Proxy != "v1" {
		t.Fatalf("SystemDNS = %+v, want Enabled=true Degraded=true Proxy=v1", sv.SystemDNS)
	}
	if strings.Contains(sv.SystemDNS.LastError, "supersecret") {
		t.Fatalf("SystemDNS.LastError leaked secret: %q", sv.SystemDNS.LastError)
	}

	// Verify /api/diagnostics/compat.
	req := httptest.NewRequest(http.MethodGet, "/api/diagnostics/compat", nil)
	req.Host = "127.0.0.1:5000"
	req.Header.Set(tokenHeader, c.token)
	rr := httptest.NewRecorder()
	c.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/diagnostics/compat: %d %s", rr.Code, rr.Body.String())
	}
	var compat process.CompatReport
	if err := json.Unmarshal(rr.Body.Bytes(), &compat); err != nil {
		t.Fatalf("unmarshal compat: %v", err)
	}

	// Verify /app.js UI text constraints.
	jsRR := httptest.NewRecorder()
	c.Handler().ServeHTTP(jsRR, httptest.NewRequest(http.MethodGet, "/app.js", nil))
	js := jsRR.Body.String()
	for _, want := range []string{"Совместимость", "DNS Windows напрямую", "Показать", "Копировать", "GitHub Releases"} {
		if !strings.Contains(js, want) {
			t.Fatalf("/app.js missing %q", want)
		}
	}
	for _, forbidden := range []string{"update.bat", "обход блокировок"} {
		if strings.Contains(strings.ToLower(js), forbidden) {
			t.Fatalf("/app.js contains forbidden phrase %q", forbidden)
		}
	}
}

func TestCompatEndpointRescansOnEveryRequest(t *testing.T) {
	cfg := config.Default()
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	defer c.shutdown()

	hvciOff := false
	reports := []process.CompatReport{
		{
			Conflicts: []process.ConflictItem{
				{Name: "v2rayN.exe", PID: 4321, Category: "vpn_proxy", Label: "v2rayN", Source: "process"},
			},
			AntiCheats:  []process.ConflictItem{},
			HVCIEnabled: &hvciOff,
		},
		{
			Conflicts:   []process.ConflictItem{},
			AntiCheats:  []process.ConflictItem{},
			HVCIEnabled: &hvciOff,
		},
	}
	calls := 0
	c.detectCompat = func() process.CompatReport {
		r := reports[calls]
		calls++
		return r
	}

	getCompat := func() process.CompatReport {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/diagnostics/compat", nil)
		req.Host = "127.0.0.1:5000"
		req.Header.Set(tokenHeader, c.token)
		rr := httptest.NewRecorder()
		c.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/diagnostics/compat: %d %s", rr.Code, rr.Body.String())
		}
		if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", cc)
		}
		var out process.CompatReport
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal compat: %v", err)
		}
		return out
	}

	first := getCompat()
	if len(first.Conflicts) != 1 || first.Conflicts[0].Name != "v2rayN.exe" || first.Conflicts[0].PID != 4321 {
		t.Fatalf("first scan = %+v, want 1 conflict (v2rayN.exe PID 4321)", first.Conflicts)
	}

	second := getCompat()
	if len(second.Conflicts) != 0 {
		t.Fatalf("second scan = %+v, want 0 conflicts after rescan", second.Conflicts)
	}
	if calls != 2 {
		t.Fatalf("detectCompat called %d times, want 2", calls)
	}

	// Verify UI requests /api/diagnostics/compat with explicit cache: "no-store".
	jsRR := httptest.NewRecorder()
	c.Handler().ServeHTTP(jsRR, httptest.NewRequest(http.MethodGet, "/app.js", nil))
	js := jsRR.Body.String()
	if !strings.Contains(js, `getJSON("/api/diagnostics/compat", { cache: "no-store" })`) {
		t.Fatalf("/app.js must fetch /api/diagnostics/compat with cache: no-store")
	}
}

func TestStateHidesBridgePassAndSubscriptionSealed(t *testing.T) {
	const (
		bridgePass = "live-auto-bridge-pass-987"
		sealedBlob = "dpapi:RAWSEALEDSUBSCRIPTIONBLOB987"
	)
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{
		{
			Name:      "VL",
			Type:      "vless",
			Link:      "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?encryption=none&type=tcp#VL",
			SOCKSPort: 10808,
		},
		{
			Name: "Sub1",
			Type: "vless",
			Sub: &config.Subscription{
				Host:   "https://panel.example.com",
				Sealed: sealedBlob,
			},
		},
	}
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	defer c.shutdown()
	c.mu.Lock()
	c.bridgeSt["VL"] = vless.Status{
		Up:        true,
		Published: "127.0.0.1:10808",
		PubUser:   "ashgate",
		PubPass:   bridgePass,
	}
	c.mu.Unlock()

	// 1. GET /api/state must never return plaintext bridge PubPass or Subscription.Sealed.
	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	req.Host = "127.0.0.1:5000"
	req.Header.Set(tokenHeader, c.token)
	rr := httptest.NewRecorder()
	c.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/state: %d %s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	if strings.Contains(body, bridgePass) {
		t.Fatal("GET /api/state leaked plaintext Bridges[].pass")
	}
	if strings.Contains(body, sealedBlob) {
		t.Fatal("GET /api/state leaked Subscription.Sealed DPAPI blob")
	}

	var sv stateView
	if err := json.Unmarshal(rr.Body.Bytes(), &sv); err != nil {
		t.Fatalf("unmarshal state: %v", err)
	}
	if sv.Bridges["VL"].PubPass != config.MaskedSecret {
		t.Fatalf("Bridges[VL].PubPass = %q, want %q", sv.Bridges["VL"].PubPass, config.MaskedSecret)
	}
	if sv.Config.Proxies[1].Sub == nil || sv.Config.Proxies[1].Sub.Sealed != "" {
		t.Fatalf("Sub.Sealed = %+v, want empty in /api/state", sv.Config.Proxies[1].Sub)
	}

	// 2. UI reveal endpoint returns the live auto-generated bridge password when LocalPass is empty.
	revReq := httptest.NewRequest(http.MethodPost, "/api/proxy/secret", strings.NewReader(`{"name":"VL","field":"localPass"}`))
	revReq.Host = "127.0.0.1:5000"
	revReq.Header.Set(tokenHeader, c.token)
	revReq.Header.Set("Content-Type", "application/json")
	revRR := httptest.NewRecorder()
	c.Handler().ServeHTTP(revRR, revReq)
	if revRR.Code != http.StatusOK {
		t.Fatalf("POST /api/proxy/secret: %d %s", revRR.Code, revRR.Body.String())
	}
	var rev map[string]string
	if err := json.Unmarshal(revRR.Body.Bytes(), &rev); err != nil {
		t.Fatal(err)
	}
	if rev["localPass"] != bridgePass {
		t.Fatalf("revealed localPass = %q, want %q", rev["localPass"], bridgePass)
	}

	// 3. Saving the masked config returned by /api/state preserves Subscription.Sealed.
	savePayload, _ := json.Marshal(map[string]any{"config": sv.Config})
	if code, resp := apiPost(t, c, "/api/config", string(savePayload)); code != http.StatusOK {
		t.Fatalf("round-trip POST /api/config: %d %s", code, resp)
	}
	c.mu.Lock()
	gotSealed := c.cfg.Proxies[1].Sub.Sealed
	c.mu.Unlock()
	if gotSealed != sealedBlob {
		t.Fatalf("Sub.Sealed after round-trip save = %q, want %q", gotSealed, sealedBlob)
	}
}

func TestLogsExportRejectsUNCAndUnsafePaths(t *testing.T) {
	initTestLogging(t)
	old := ExportLogsFunc
	defer func() { ExportLogsFunc = old }()

	called := false
	ExportLogsFunc = func(_ context.Context, _, destPath string) (string, error) {
		called = true
		return destPath, nil
	}
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	defer c.shutdown()

	badPaths := []string{
		`\\attacker.example\share\diag.zip`,
		`//attacker.example/share/diag.zip`,
		`\\?\UNC\attacker.example\share\diag.zip`,
		`\\.\pipe\ashgate`,
		`..\escape.zip`,
		`relative\diag.zip`,
		filepath.Join(t.TempDir(), "not-a-zip.exe"),
	}
	for _, p := range badPaths {
		body, _ := json.Marshal(map[string]any{"path": p, "reveal": false})
		code, resp := apiPost(t, c, "/api/logs/export", string(body))
		if code == http.StatusOK {
			t.Fatalf("POST /api/logs/export accepted unsafe path %q: %d %s", p, code, resp)
		}
		if called {
			t.Fatalf("ExportLogsFunc was invoked for unsafe path %q", p)
		}
	}
}

func TestHiddenWindowDefersAutomaticProbe(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{visible: func() bool { return false }})
	defer c.shutdown()
	code, body := apiPost(t, c, "/api/probe", `{"name":"missing","auto":true}`)
	if code != 200 || !strings.Contains(string(body), "deferred") {
		t.Fatalf("%d: %s", code, body)
	}
}
