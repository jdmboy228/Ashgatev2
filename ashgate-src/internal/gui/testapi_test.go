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
	if info.Token != c.token || info.Token == "" {
		t.Fatalf("token = %q, want %q", info.Token, c.token)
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
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("/app.js missing %q", want)
		}
	}
}
