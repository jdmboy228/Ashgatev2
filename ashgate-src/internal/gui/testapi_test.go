package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/logging"
	"ashgate/internal/version"
)

func assertLogHasNoToken(t *testing.T, logDir, token string) {
	t.Helper()
	logging.Flush(5 * time.Second)
	data, err := os.ReadFile(filepath.Join(logDir, "ashgate.jsonl"))
	if err != nil {
		t.Fatalf("read ashgate.jsonl: %v", err)
	}
	if strings.Contains(string(data), token) {
		t.Fatalf("runtime token leaked into ashgate.jsonl")
	}
}

func TestTestAPIDefaultDisabledAndCleansStaleFile(t *testing.T) {
	logDir := initTestLogging(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	apiPath := filepath.Join(dir, "Ashgate", "test-api.json")

	if err := os.MkdirAll(filepath.Dir(apiPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(apiPath, []byte(`{"stale":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	if cfg.AllowLocalTests {
		t.Fatal("default AllowLocalTests must be false")
	}

	c := newController(cfgPath, cfg, nil, hooks{})
	defer c.shutdown()
	c.testAPIMu.Lock()
	c.testAPIPath = apiPath
	c.testAPIMu.Unlock()

	c.setLocalAPIURL("http://127.0.0.1:41234")

	if _, err := os.Stat(apiPath); !os.IsNotExist(err) {
		t.Fatalf("expected stale test-api.json to be removed, stat err = %v", err)
	}

	recs := readLogRecords(t, logDir)
	if rec := findRecord(recs, logging.EventTestAPIEnabled); rec != nil {
		t.Fatalf("unexpected %s record: %+v", logging.EventTestAPIEnabled, rec)
	}
	if rec := findRecord(recs, logging.EventTestAPIDisabled); rec != nil {
		t.Fatalf("unexpected %s record on startup cleanup: %+v", logging.EventTestAPIDisabled, rec)
	}
	assertLogHasNoToken(t, logDir, c.token)
}

func TestTestAPILifecycleViaConfigAndShutdown(t *testing.T) {
	logDir := initTestLogging(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	apiPath := filepath.Join(dir, "Ashgate", "test-api.json")

	const apiURL = "http://127.0.0.1:54321"
	c := newController(cfgPath, config.Default(), nil, hooks{})
	c.testAPIMu.Lock()
	c.testAPIPath = apiPath
	c.testAPIMu.Unlock()
	c.setLocalAPIURL(apiURL)

	// Enable via POST /api/config.
	next := cloneCfg(c.cfg)
	next.AllowLocalTests = true
	payload, err := json.Marshal(map[string]any{"config": next})
	if err != nil {
		t.Fatal(err)
	}
	code, resp := postWithOp(t, c, "/api/config", string(payload), "testapi00001")
	if code != http.StatusOK {
		t.Fatalf("enable POST /api/config: %d %s", code, resp)
	}

	raw, err := os.ReadFile(apiPath)
	if err != nil {
		t.Fatalf("read test-api.json: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal raw map: %v", err)
	}
	if len(fields) != 5 {
		t.Fatalf("expected exactly 5 JSON fields, got %d: %v", len(fields), fields)
	}
	for _, key := range []string{"url", "token", "pid", "version", "createdAt"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("missing JSON field %q in %v", key, fields)
		}
	}

	var info testAPIInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatalf("unmarshal testAPIInfo: %v", err)
	}
	if info.URL != apiURL {
		t.Fatalf("url = %q, want %q", info.URL, apiURL)
	}
	if info.Token != c.testToken || info.Token == c.token || info.Token == "" {
		t.Fatalf("token = %q, want scoped testToken %q (not UI token %q)", info.Token, c.testToken, c.token)
	}
	if info.PID != os.Getpid() {
		t.Fatalf("pid = %d, want %d", info.PID, os.Getpid())
	}
	if info.Version != version.Version {
		t.Fatalf("version = %q, want %q", info.Version, version.Version)
	}
	if !strings.HasSuffix(info.CreatedAt, "Z") {
		t.Fatalf("createdAt = %q, want UTC RFC3339 ending in Z", info.CreatedAt)
	}
	if _, err := time.Parse(time.RFC3339, info.CreatedAt); err != nil {
		t.Fatalf("createdAt parse: %v", err)
	}

	verifyTestAPIFileACL(t, apiPath)

	recs := readLogRecords(t, logDir)
	enRec := findRecord(recs, logging.EventTestAPIEnabled)
	if enRec == nil {
		t.Fatalf("missing %s log record", logging.EventTestAPIEnabled)
	}
	if enRec["component"] != "app" || enRec["level"] != "INFO" {
		t.Fatalf("unexpected enabled record metadata: %+v", enRec)
	}
	if enRec["url"] != apiURL || enRec["path"] != apiPath {
		t.Fatalf("unexpected enabled record attrs: %+v", enRec)
	}
	if _, hasTok := enRec["token"]; hasTok {
		t.Fatalf("enabled record unexpectedly has token field: %+v", enRec)
	}
	assertLogHasNoToken(t, logDir, c.token)
	assertLogHasNoToken(t, logDir, c.testToken)

	// Disable via POST /api/config.
	off := cloneCfg(next)
	off.AllowLocalTests = false
	payload, err = json.Marshal(map[string]any{"config": off})
	if err != nil {
		t.Fatal(err)
	}
	code, resp = postWithOp(t, c, "/api/config", string(payload), "testapi00002")
	if code != http.StatusOK {
		t.Fatalf("disable POST /api/config: %d %s", code, resp)
	}
	if _, err := os.Stat(apiPath); !os.IsNotExist(err) {
		t.Fatalf("expected test-api.json deleted on disable, stat err = %v", err)
	}

	recs = readLogRecords(t, logDir)
	disRec := findRecord(recs, logging.EventTestAPIDisabled)
	if disRec == nil {
		t.Fatalf("missing %s log record on disable", logging.EventTestAPIDisabled)
	}
	if disRec["component"] != "app" || disRec["level"] != "INFO" || disRec["reason"] != "config" {
		t.Fatalf("unexpected disabled record: %+v", disRec)
	}
	assertLogHasNoToken(t, logDir, c.token)
	assertLogHasNoToken(t, logDir, c.testToken)

	// Re-enable and verify shutdown deletes test-api.json and logs test_api.disabled.
	code, resp = postWithOp(t, c, "/api/config", func() string {
		b, _ := json.Marshal(map[string]any{"config": next})
		return string(b)
	}(), "testapi00003")
	if code != http.StatusOK {
		t.Fatalf("re-enable POST /api/config: %d %s", code, resp)
	}
	if _, err := os.Stat(apiPath); err != nil {
		t.Fatalf("expected test-api.json to exist after re-enable: %v", err)
	}

	c.shutdown()
	if _, err := os.Stat(apiPath); !os.IsNotExist(err) {
		t.Fatalf("expected test-api.json deleted on shutdown, stat err = %v", err)
	}

	recs = readLogRecords(t, logDir)
	var exitDis map[string]any
	for _, r := range recs {
		if r["event"] == logging.EventTestAPIDisabled && r["reason"] == "exit" {
			exitDis = r
		}
	}
	if exitDis == nil {
		t.Fatalf("missing %s record with reason=exit", logging.EventTestAPIDisabled)
	}
	assertLogHasNoToken(t, logDir, c.token)
	assertLogHasNoToken(t, logDir, c.testToken)
}

func TestEngineViewAndDiffForAllowLocalTests(t *testing.T) {
	a := config.Default()
	b := cloneCfg(a)
	b.AllowLocalTests = true
	if engineView(a) != engineView(b) {
		t.Fatal("engineView should ignore AllowLocalTests so toggling does not restart bridges/engine")
	}
	joined := strings.Join(configDiffChanges(a, b), "\n")
	if !strings.Contains(joined, "allowLocalTests: false → true") {
		t.Fatalf("configDiffChanges missing allowLocalTests diff: %q", joined)
	}
}

func TestUIServesLocalTestsToggle(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	defer c.shutdown()
	rr := httptest.NewRecorder()
	c.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/app.js", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("/app.js: %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"Разрешить локальные тесты",
		`toggle("local-tests"`,
		"allowLocalTests",
		`%ProgramData%\\Ashgate\\test-api.json`,
		"Администраторам и SYSTEM",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("/app.js missing %q", want)
		}
	}
}

func TestTestTokenScopedPermissionsAndKillSwitchProtection(t *testing.T) {
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.AllowLocalTests = false
	cfg.Proxies = []config.Proxy{
		{
			Name:     "s5",
			Type:     "socks5",
			Address:  "127.0.0.1:1080",
			Username: "alice",
			Password: "super-secret-socks-pass",
		},
	}
	on := true
	cfg.Rules = []config.Rule{
		{
			Enabled: &on,
			Process: "protected.exe",
			Action:  "proxy",
			Proxy:   "s5",
		},
	}

	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	defer c.shutdown()
	h := c.Handler()

	doReq := func(method, path, tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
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

	// Unauthenticated (authNone) is rejected everywhere.
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodGet, "/api/state", ""},
		{http.MethodGet, "/api/diagnostics/compat", ""},
		{http.MethodPost, "/api/proxy/secret", `{"name":"s5"}`},
		{http.MethodPost, "/api/proxy/qr", `{"name":"s5"}`},
		{http.MethodPost, "/api/config", `{"config":{}}`},
	} {
		if rr := doReq(tc.method, tc.path, "", tc.body); rr.Code != http.StatusForbidden {
			t.Fatalf("authNone %s %s: got %d want 403", tc.method, tc.path, rr.Code)
		}
	}

	// testToken is rejected while AllowLocalTests is false.
	if rr := doReq(http.MethodGet, "/api/state", c.testToken, ""); rr.Code != http.StatusForbidden {
		t.Fatalf("testToken with AllowLocalTests=false GET /api/state: got %d want 403", rr.Code)
	}
	if rr := doReq(http.MethodPost, "/api/config", c.testToken, `{"config":{}}`); rr.Code != http.StatusForbidden {
		t.Fatalf("testToken with AllowLocalTests=false POST /api/config: got %d want 403", rr.Code)
	}

	// Enable AllowLocalTests via UI token.
	enableCfg := cloneCfg(c.cfg)
	enableCfg.AllowLocalTests = true
	enablePayload, _ := json.Marshal(map[string]any{"config": enableCfg})
	if rr := doReq(http.MethodPost, "/api/config", c.token, string(enablePayload)); rr.Code != http.StatusOK {
		t.Fatalf("UI enable AllowLocalTests: got %d (%s)", rr.Code, rr.Body.String())
	}

	// testToken can read masked /api/state and /api/diagnostics/compat.
	rr := doReq(http.MethodGet, "/api/state", c.testToken, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("testToken GET /api/state: got %d (%s)", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "super-secret-socks-pass") {
		t.Fatal("testToken GET /api/state leaked plaintext proxy password")
	}
	if !strings.Contains(rr.Body.String(), config.MaskedSecret) {
		t.Fatal("testToken GET /api/state did not mask proxy password")
	}
	if rr := doReq(http.MethodGet, "/api/diagnostics/compat", c.testToken, ""); rr.Code != http.StatusOK {
		t.Fatalf("testToken GET /api/diagnostics/compat: got %d", rr.Code)
	}

	// testToken MUST get 403 on secret reveal and QR endpoints.
	if rr := doReq(http.MethodPost, "/api/proxy/secret", c.testToken, `{"name":"s5"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("testToken POST /api/proxy/secret: got %d want 403", rr.Code)
	}
	if rr := doReq(http.MethodPost, "/api/proxy/qr", c.testToken, `{"name":"s5"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("testToken POST /api/proxy/qr: got %d want 403", rr.Code)
	}

	// testToken MUST get 403 when disabling KillSwitch globally.
	disableGlobalKS := cloneCfg(c.cfg)
	disableGlobalKS.KillSwitch = false
	maskProxySecrets(disableGlobalKS)
	b, _ := json.Marshal(map[string]any{"config": disableGlobalKS})
	if rr := doReq(http.MethodPost, "/api/config", c.testToken, string(b)); rr.Code != http.StatusForbidden {
		t.Fatalf("testToken disable global KillSwitch: got %d want 403", rr.Code)
	}

	// testToken MUST get 403 when removing a protected enabled proxy rule.
	removeRule := cloneCfg(c.cfg)
	removeRule.Rules = nil
	maskProxySecrets(removeRule)
	b, _ = json.Marshal(map[string]any{"config": removeRule})
	if rr := doReq(http.MethodPost, "/api/config", c.testToken, string(b)); rr.Code != http.StatusForbidden {
		t.Fatalf("testToken remove protected rule: got %d want 403", rr.Code)
	}

	// testToken MUST get 403 when disabling a protected rule or setting its KillSwitch=false or Action=direct.
	off := false
	for _, mutate := range []struct {
		name string
		fn   func(*config.Config)
	}{
		{"disable rule", func(x *config.Config) { x.Rules[0].Enabled = &off }},
		{"rule killSwitch=false", func(x *config.Config) { x.Rules[0].KillSwitch = &off }},
		{"rule action=direct", func(x *config.Config) { x.Rules[0].Action = "direct"; x.Rules[0].Proxy = "" }},
	} {
		cand := cloneCfg(c.cfg)
		mutate.fn(cand)
		maskProxySecrets(cand)
		b, _ := json.Marshal(map[string]any{"config": cand})
		if rr := doReq(http.MethodPost, "/api/config", c.testToken, string(b)); rr.Code != http.StatusForbidden {
			t.Fatalf("testToken %s: got %d want 403", mutate.name, rr.Code)
		}
	}

	// testToken CAN add an extra rule when existing kill-switch protections stay intact.
	addRule := cloneCfg(c.cfg)
	addRule.Rules = append(addRule.Rules, config.Rule{Enabled: &on, Process: "stress_client.exe", Action: "proxy", Proxy: "s5"})
	maskProxySecrets(addRule)
	b, _ = json.Marshal(map[string]any{"config": addRule})
	if rr := doReq(http.MethodPost, "/api/config", c.testToken, string(b)); rr.Code != http.StatusOK {
		t.Fatalf("testToken add non-destructive rule: got %d (%s)", rr.Code, rr.Body.String())
	}
	c.mu.Lock()
	gotPass := c.cfg.Proxies[0].Password
	c.mu.Unlock()
	if gotPass != "super-secret-socks-pass" {
		t.Fatalf("proxy password corrupted after testToken save: %q", gotPass)
	}
}

func TestTestTokenAllowListAndProtectionHardening(t *testing.T) {
	cfg := config.Default()
	cfg.KillSwitch = true
	cfg.AllowLocalTests = true
	on := true
	cfg.RUProtection = &on
	cfg.RUProtectPublished = &on
	cfg.DNS.SystemResolver = "tunnel"
	cfg.Proxies = []config.Proxy{
		{
			Name:     "s5",
			Type:     "socks5",
			Address:  "127.0.0.1:1080",
			Username: "alice",
			Password: "super-secret-socks-pass",
		},
	}
	cfg.Rules = []config.Rule{
		{Enabled: &on, Process: "protected.exe", Action: "proxy", Proxy: "s5"},
	}

	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	defer c.shutdown()
	h := c.Handler()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = "127.0.0.1:5000"
		req.Header.Set(tokenHeader, c.testToken)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// Disallowed endpoints MUST return 403 for authTest.
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/stop", `{}`},
		{http.MethodPost, "/api/logs/export", `{"path":"C:\\Temp\\x.zip","reveal":false}`},
		{http.MethodPost, "/api/window", `{"op":"quit"}`},
		{http.MethodPost, "/api/reveal", `{}`},
		{http.MethodPost, "/api/browse", `{}`},
		{http.MethodPost, "/api/subscription", `{"name":"s","url":"https://example.com/sub"}`},
		{http.MethodPost, "/api/subscription/refresh", `{"name":"s"}`},
		{http.MethodPost, "/api/log/level", `{"level":"error"}`},
		{http.MethodPost, "/api/update/open", `{}`},
		{http.MethodGet, "/api/debug/pprof/heap", ""},
	} {
		if rr := doReq(tc.method, tc.path, tc.body); rr.Code != http.StatusForbidden {
			t.Fatalf("authTest %s %s: got %d want 403", tc.method, tc.path, rr.Code)
		}
	}

	// Allowed read-only endpoints still succeed.
	for _, path := range []string{"/api/state", "/api/ru/classify?domain=yandex.ru", "/api/diagnostics/compat", "/api/direct"} {
		if rr := doReq(http.MethodGet, path, ""); rr.Code != http.StatusOK {
			t.Fatalf("authTest GET %s: got %d want 200", path, rr.Code)
		}
	}

	// authTest MUST get 403 when trying to weaken RU protection, DNS, proxies,
	// directDomains, ruBypassExclude, or set autostart via POST /api/config.
	off := false
	for _, mutate := range []struct {
		name string
		fn   func(*config.Config)
	}{
		{"disable ruProtection", func(x *config.Config) { x.RUProtection = &off }},
		{"disable ruProtectPublished", func(x *config.Config) { x.RUProtectPublished = &off }},
		{"systemResolver direct", func(x *config.Config) { x.DNS.SystemResolver = "direct" }},
		{"dns mode direct", func(x *config.Config) { x.DNS.Mode = "direct" }},
		{"poison directDomains", func(x *config.Config) { x.DirectDomains = append(x.DirectDomains, "evil.example") }},
		{"modify ruBypassExclude", func(x *config.Config) { x.RUBypassExclude = []string{"yandex.ru"} }},
		{"edit proxy address", func(x *config.Config) { x.Proxies[0].Address = "198.51.100.1:1080" }},
		{"add proxy", func(x *config.Config) {
			x.Proxies = append(x.Proxies, config.Proxy{Name: "p2", Type: "http", Address: "127.0.0.1:8080"})
		}},
	} {
		cand := cloneCfg(c.cfg)
		mutate.fn(cand)
		maskProxySecrets(cand)
		b, _ := json.Marshal(map[string]any{"config": cand})
		if rr := doReq(http.MethodPost, "/api/config", string(b)); rr.Code != http.StatusForbidden {
			t.Fatalf("authTest POST /api/config (%s): got %d want 403 (%s)", mutate.name, rr.Code, rr.Body.String())
		}
	}

	// authTest MUST get 403 when passing autostart flag in POST /api/config.
	cand := cloneCfg(c.cfg)
	maskProxySecrets(cand)
	b, _ := json.Marshal(map[string]any{"config": cand, "autostart": true})
	if rr := doReq(http.MethodPost, "/api/config", string(b)); rr.Code != http.StatusForbidden {
		t.Fatalf("authTest POST /api/config with autostart: got %d want 403", rr.Code)
	}
}
