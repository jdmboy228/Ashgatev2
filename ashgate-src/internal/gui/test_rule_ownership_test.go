package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ashgate/internal/config"
)

func TestCanonicalRuleKey(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`app.exe`, `app.exe`},
		{`  "App.EXE"  `, `app.exe`},
		{`C:\TestApps\Client.exe`, `c:\testapps\client.exe`},
		{` "C:/TestApps//Sub///Client.EXE" `, `c:\testapps\sub\client.exe`},
		{` "C:/TestApps//Sub///Client.EXE/" `, `c:\testapps\sub\client.exe`},
		{`c:\testapps\client.exe\`, `c:\testapps\client.exe`},
		{`\\Server\Share\\App.exe\`, `\\server\share\app.exe`},
		{`//Server/Share/App.exe/`, `\\server\share\app.exe`},
		{`*\Vendor\app-*\Tool.exe`, `*\vendor\app-*\tool.exe`},
	}

	for _, tc := range cases {
		if got := canonicalRuleKey(tc.in); got != tc.want {
			t.Errorf("canonicalRuleKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func newTestOwnershipController(t *testing.T, cfgPath string, cfg *config.Config) *controller {
	t.Helper()
	if cfg == nil {
		cfg = config.Default()
	}
	cfg.AllowLocalTests = true
	if len(cfg.Proxies) == 0 {
		cfg.Proxies = []config.Proxy{
			{Name: "s5", Type: "socks5", Address: "127.0.0.1:1080"},
			{Name: "s5_alt", Type: "socks5", Address: "127.0.0.1:1081"},
		}
	}
	c := newController(cfgPath, cfg, nil, hooks{})
	t.Cleanup(c.shutdown)
	return c
}

func doAPIReq(h http.Handler, method, host, origin, tok, contentType, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if host == "" {
		host = "127.0.0.1:5000"
	}
	req.Host = host
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if tok != "" {
		req.Header.Set(tokenHeader, tok)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	} else if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func postConfigReq(t *testing.T, h http.Handler, tok string, cfg *config.Config) *httptest.ResponseRecorder {
	t.Helper()
	cand := cloneCfg(cfg)
	maskProxySecrets(cand)
	b, err := json.Marshal(map[string]any{"config": cand})
	if err != nil {
		t.Fatal(err)
	}
	return doAPIReq(h, http.MethodPost, "127.0.0.1:5000", "", tok, "application/json", "/api/config", string(b))
}

func TestTestRuleOwnershipTempRuleWithKillSwitchRollbackAndConfigDelete(t *testing.T) {
	on := true
	for _, mode := range []string{"rollback_endpoint", "config_delete"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "config.json")
			ownPath := filepath.Join(dir, "test-rule-ownership.json")

			base := config.Default()
			base.Proxies = []config.Proxy{{Name: "s5", Type: "socks5", Address: "127.0.0.1:1080"}}
			base.Rules = []config.Rule{
				{Enabled: &on, Process: `C:\TestApps\user_protected.exe`, Action: "proxy", Proxy: "s5", KillSwitch: &on},
			}
			c := newTestOwnershipController(t, cfgPath, base)
			h := c.Handler()

			// testToken creates temporary rule with killSwitch=true.
			add := cloneCfg(c.cfg)
			add.Rules = append(add.Rules, config.Rule{
				Enabled:    &on,
				Process:    `C:\TestApps\temp_stress.exe`,
				Action:     "proxy",
				Proxy:      "s5",
				KillSwitch: &on,
			})
			if rr := postConfigReq(t, h, c.testToken, add); rr.Code != http.StatusOK {
				t.Fatalf("add temp rule: got %d (%s)", rr.Code, rr.Body.String())
			}

			if _, err := os.Stat(ownPath); err != nil {
				t.Fatalf("expected ownership file to exist: %v", err)
			}

			switch mode {
			case "rollback_endpoint":
				body := `{"processes":["c:/TestApps//temp_stress.exe"]}`
				rr := doAPIReq(h, http.MethodPost, "", "", c.testToken, "", "/api/test/rules/rollback", body)
				if rr.Code != http.StatusOK {
					t.Fatalf("rollback endpoint: got %d (%s)", rr.Code, rr.Body.String())
				}
				var resp testRollbackResponse
				if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
					t.Fatal(err)
				}
				if !resp.OK || len(resp.Removed) != 1 || len(resp.Restored) != 0 || len(resp.Remaining) != 0 {
					t.Fatalf("unexpected rollback response: %+v", resp)
				}
			case "config_delete":
				del := cloneCfg(c.cfg)
				del.Rules = del.Rules[:1]
				if rr := postConfigReq(t, h, c.testToken, del); rr.Code != http.StatusOK {
					t.Fatalf("config delete temp rule: got %d (%s)", rr.Code, rr.Body.String())
				}
			}

			c.mu.Lock()
			gotRules := slices.Clone(c.cfg.Rules)
			gotOwnedLen := len(c.testRules)
			c.mu.Unlock()

			if len(gotRules) != 1 || gotRules[0].Process != `C:\TestApps\user_protected.exe` {
				t.Fatalf("unexpected remaining rules: %+v", gotRules)
			}
			if gotOwnedLen != 0 {
				t.Fatalf("expected empty ownership map, got %d entries", gotOwnedLen)
			}
			if _, err := os.Stat(ownPath); !os.IsNotExist(err) {
				t.Fatalf("expected ownership file removed when empty, stat err = %v", err)
			}
		})
	}
}

func TestTestRuleOwnershipTempRuleSurvivesGlobalKillSwitchEnable(t *testing.T) {
	on := true
	off := false
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	c := newTestOwnershipController(t, cfgPath, nil)
	h := c.Handler()

	// Create temporary rule with killSwitch=false.
	add := cloneCfg(c.cfg)
	add.Rules = []config.Rule{
		{Enabled: &on, Process: `C:\TestApps\temp_no_ks.exe`, Action: "proxy", Proxy: "s5", KillSwitch: &off},
	}
	if rr := postConfigReq(t, h, c.testToken, add); rr.Code != http.StatusOK {
		t.Fatalf("add temp rule: got %d (%s)", rr.Code, rr.Body.String())
	}

	// Enable global KillSwitch via UI token (without editing the rule itself).
	enableKS := cloneCfg(c.cfg)
	enableKS.KillSwitch = true
	if rr := postConfigReq(t, h, c.token, enableKS); rr.Code != http.StatusOK {
		t.Fatalf("UI enable global KillSwitch: got %d (%s)", rr.Code, rr.Body.String())
	}

	// Also add a second temp rule with KillSwitch=nil (inheriting global KS=true).
	add2 := cloneCfg(c.cfg)
	add2.Rules = append(add2.Rules, config.Rule{
		Enabled: &on, Process: `C:\TestApps\temp_inherit_ks.exe`, Action: "proxy", Proxy: "s5",
	})
	if rr := postConfigReq(t, h, c.testToken, add2); rr.Code != http.StatusOK {
		t.Fatalf("add second temp rule: got %d (%s)", rr.Code, rr.Body.String())
	}

	// Empty body rolls back all owned rules while keeping global KillSwitch=true.
	rr := doAPIReq(h, http.MethodPost, "", "", c.testToken, "", "/api/test/rules/rollback", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("rollback all: got %d (%s)", rr.Code, rr.Body.String())
	}
	var resp testRollbackResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || len(resp.Removed) != 2 || len(resp.Remaining) != 0 {
		t.Fatalf("unexpected rollback response: %+v", resp)
	}

	c.mu.Lock()
	ks := c.cfg.KillSwitch
	rulesCount := len(c.cfg.Rules)
	c.mu.Unlock()
	if !ks {
		t.Fatal("global KillSwitch should remain true after rollback")
	}
	if rulesCount != 0 {
		t.Fatalf("expected 0 rules left, got %d", rulesCount)
	}
}

func TestTestRuleOwnershipPersistsAcrossControllerRestart(t *testing.T) {
	on := true
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	ownPath := filepath.Join(dir, "test-rule-ownership.json")

	base := config.Default()
	base.KillSwitch = true
	base.Proxies = []config.Proxy{{Name: "s5", Type: "socks5", Address: "127.0.0.1:1080"}}
	base.Rules = []config.Rule{
		{Enabled: &on, Process: `C:\TestApps\foreign.exe`, Action: "proxy", Proxy: "s5"},
	}

	c1 := newTestOwnershipController(t, cfgPath, base)
	h1 := c1.Handler()

	add := cloneCfg(c1.cfg)
	add.Rules = append(add.Rules, config.Rule{
		Enabled: &on, Process: `C:\TestApps\temp_restart.exe`, Action: "proxy", Proxy: "s5", KillSwitch: &on,
	})
	if rr := postConfigReq(t, h1, c1.testToken, add); rr.Code != http.StatusOK {
		t.Fatalf("c1 add temp rule: got %d (%s)", rr.Code, rr.Body.String())
	}
	c1.shutdown()

	// Simulate process restart loading config.json and test-rule-ownership.json.
	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load after restart: %v", err)
	}
	c2 := newController(cfgPath, reloaded, nil, hooks{})
	defer c2.shutdown()
	h2 := c2.Handler()

	// New testToken can roll back the owned rule even though KillSwitch=true.
	rr := doAPIReq(h2, http.MethodPost, "", "", c2.testToken, "", "/api/test/rules/rollback", `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("c2 rollback: got %d (%s)", rr.Code, rr.Body.String())
	}
	var resp testRollbackResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || !slices.Equal(resp.Removed, []string{`C:\TestApps\temp_restart.exe`}) || len(resp.Remaining) != 0 {
		t.Fatalf("unexpected c2 rollback response: %+v", resp)
	}
	if _, err := os.Stat(ownPath); !os.IsNotExist(err) {
		t.Fatalf("expected ownership file removed after c2 rollback, stat err = %v", err)
	}

	// Corrupted ownership file must fail safe (empty registry, no extra permissions).
	if err := os.WriteFile(ownPath, []byte(`{not-valid-json`), 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded2, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	c3 := newController(cfgPath, reloaded2, nil, hooks{})
	defer c3.shutdown()
	c3.mu.Lock()
	c3Owned := len(c3.testRules)
	c3.mu.Unlock()
	if c3Owned != 0 {
		t.Fatalf("corrupted ownership file should yield empty map, got %d", c3Owned)
	}

	// Stale HadOriginal=false entry missing from config.Rules must be dropped on load.
	staleJSON := `{"c:\\testapps\\gone.exe":{"process":"C:\\TestApps\\gone.exe","hadOriginal":false}}`
	if err := os.WriteFile(ownPath, []byte(staleJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	c4 := newController(cfgPath, reloaded2, nil, hooks{})
	defer c4.shutdown()
	c4.mu.Lock()
	c4Owned := len(c4.testRules)
	c4.mu.Unlock()
	if c4Owned != 0 {
		t.Fatalf("stale ownership entry should be pruned on startup, got %d", c4Owned)
	}
}

func TestTestRuleOwnershipSubstitutedUserRuleRestoreAndProtection(t *testing.T) {
	on := true
	off := false
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	ownPath := filepath.Join(dir, "test-rule-ownership.json")

	base := config.Default()
	base.Proxies = []config.Proxy{
		{Name: "s5", Type: "socks5", Address: "127.0.0.1:1080"},
		{Name: "s5_alt", Type: "socks5", Address: "127.0.0.1:1081"},
	}
	origRule := config.Rule{
		Enabled:           &on,
		Process:           `C:\TestApps\browser.exe`,
		Action:            "direct",
		Companions:        []string{"helper.exe"},
		ExcludeCompanions: []string{"updater.exe"},
	}
	origProxyNoKS := config.Rule{
		Enabled:    &on,
		Process:    `C:\TestApps\chat.exe`,
		Action:     "proxy",
		Proxy:      "s5_alt",
		KillSwitch: &off,
	}
	base.Rules = []config.Rule{origRule, origProxyNoKS}

	c := newTestOwnershipController(t, cfgPath, base)
	h := c.Handler()

	// Substitute both rules with proxy + killSwitch=true.
	sub := cloneCfg(c.cfg)
	sub.Rules[0] = config.Rule{Enabled: &on, Process: `C:\TestApps\browser.exe`, Action: "proxy", Proxy: "s5", KillSwitch: &on}
	sub.Rules[1] = config.Rule{Enabled: &on, Process: `C:\TestApps\chat.exe`, Action: "proxy", Proxy: "s5", KillSwitch: &on}
	if rr := postConfigReq(t, h, c.testToken, sub); rr.Code != http.StatusOK {
		t.Fatalf("substitute rules: got %d (%s)", rr.Code, rr.Body.String())
	}

	// Second edit to substituted rule must NOT overwrite Originals.
	sub2 := cloneCfg(c.cfg)
	sub2.Rules[0].Proxy = "s5_alt"
	if rr := postConfigReq(t, h, c.testToken, sub2); rr.Code != http.StatusOK {
		t.Fatalf("second edit of substituted rule: got %d (%s)", rr.Code, rr.Body.String())
	}

	// Deleting a substituted rule via POST /api/config must return 403.
	del := cloneCfg(c.cfg)
	del.Rules = del.Rules[1:]
	if rr := postConfigReq(t, h, c.testToken, del); rr.Code != http.StatusForbidden {
		t.Fatalf("delete substituted rule via /api/config: got %d want 403", rr.Code)
	}

	// Weakening substituted rule into something OTHER than Originals must return 403.
	wrongWeaken := cloneCfg(c.cfg)
	wrongWeaken.Rules[0] = config.Rule{Enabled: &on, Process: `C:\TestApps\browser.exe`, Action: "block"}
	if rr := postConfigReq(t, h, c.testToken, wrongWeaken); rr.Code != http.StatusForbidden {
		t.Fatalf("weaken substituted rule to block: got %d want 403", rr.Code)
	}
	wrongNoKS := cloneCfg(c.cfg)
	wrongNoKS.Rules[1].Proxy = "s5" // original had s5_alt, not s5
	wrongNoKS.Rules[1].KillSwitch = &off
	if rr := postConfigReq(t, h, c.testToken, wrongNoKS); rr.Code != http.StatusForbidden {
		t.Fatalf("weaken substituted rule to wrong proxy: got %d want 403", rr.Code)
	}

	// Exact restore of browser.exe via POST /api/config (omitting Children/Enabled defaults) succeeds.
	exactViaConfig := cloneCfg(c.cfg)
	exactViaConfig.Rules[0] = config.Rule{
		Process:           `c:/TestApps/browser.exe`,
		Action:            "direct",
		Children:          &on,
		Companions:        []string{"helper.exe"},
		ExcludeCompanions: []string{"updater.exe"},
	}
	if rr := postConfigReq(t, h, c.testToken, exactViaConfig); rr.Code != http.StatusOK {
		t.Fatalf("exact restore via /api/config: got %d (%s)", rr.Code, rr.Body.String())
	}

	// Only chat.exe should remain in ownership.
	c.mu.Lock()
	if len(c.testRules) != 1 {
		c.mu.Unlock()
		t.Fatalf("expected 1 owned rule left, got %+v", c.testRules)
	}
	c.mu.Unlock()

	// Restore chat.exe via POST /api/test/rules/rollback.
	rr := doAPIReq(h, http.MethodPost, "", "", c.testToken, "", "/api/test/rules/rollback", `{"processes":["C:\\TestApps\\chat.exe"]}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("rollback chat.exe: got %d (%s)", rr.Code, rr.Body.String())
	}
	var resp testRollbackResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || !slices.Equal(resp.Restored, []string{`C:\TestApps\chat.exe`}) || len(resp.Remaining) != 0 {
		t.Fatalf("unexpected rollback response: %+v", resp)
	}

	c.mu.Lock()
	gotChat := c.cfg.Rules[1]
	c.mu.Unlock()
	if gotChat.Action != "proxy" || gotChat.Proxy != "s5_alt" || !sameBoolPtr(gotChat.KillSwitch, &off) {
		t.Fatalf("chat.exe not restored to original: %+v", gotChat)
	}
	if _, err := os.Stat(ownPath); !os.IsNotExist(err) {
		t.Fatalf("expected ownership file removed after full restore, stat err = %v", err)
	}
}

func TestTestRuleOwnershipProtectsForeignRulesAndGroups(t *testing.T) {
	on := true
	off := false
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	base := config.Default()
	base.Proxies = []config.Proxy{
		{Name: "s5", Type: "socks5", Address: "127.0.0.1:1080"},
		{Name: "s5_alt", Type: "socks5", Address: "127.0.0.1:1081"},
	}
	base.Groups = []config.Group{
		{Name: "grp", Enabled: &on, Action: "proxy", Proxy: "s5"},
	}
	base.Rules = []config.Rule{
		{Enabled: &on, Process: `C:\TestApps\foreign.exe`, Action: "proxy", Proxy: "s5", KillSwitch: &on},
		{Enabled: &on, Process: `C:\TestApps\grouped.exe`, Group: "grp", KillSwitch: &on},
	}

	c := newTestOwnershipController(t, cfgPath, base)
	h := c.Handler()

	// Add one owned rule so we can also test mixed rollback requests.
	add := cloneCfg(c.cfg)
	add.Rules = append(add.Rules, config.Rule{
		Enabled: &on, Process: `C:\TestApps\owned.exe`, Action: "proxy", Proxy: "s5", KillSwitch: &on,
	})
	if rr := postConfigReq(t, h, c.testToken, add); rr.Code != http.StatusOK {
		t.Fatalf("add owned rule: got %d (%s)", rr.Code, rr.Body.String())
	}

	// All mutations to foreign protected rules via POST /api/config must fail with 403.
	mutations := []struct {
		name string
		fn   func(*config.Config)
	}{
		{"swap proxy", func(x *config.Config) { x.Rules[0].Proxy = "s5_alt" }},
		{"set children=false", func(x *config.Config) { x.Rules[0].Children = &off }},
		{"set tcpOnly=true", func(x *config.Config) { x.Rules[0].TCPOnly = true }},
		{"change companions", func(x *config.Config) { x.Rules[0].Companions = []string{"side.exe"} }},
		{"change excludeCompanions", func(x *config.Config) { x.Rules[0].ExcludeCompanions = []string{"skip.exe"} }},
		{"change process slash/case", func(x *config.Config) { x.Rules[0].Process = `c:/TestApps/foreign.exe` }},
		{"duplicate rule via slash", func(x *config.Config) {
			x.Rules = append(x.Rules, config.Rule{Enabled: &on, Process: `c:/TestApps/foreign.exe`, Action: "direct"})
		}},
		{"weaken group action", func(x *config.Config) { x.Groups[0].Action = "direct"; x.Groups[0].Proxy = "" }},
		{"disable group", func(x *config.Config) { x.Groups[0].Enabled = &off }},
		{"swap group proxy", func(x *config.Config) { x.Groups[0].Proxy = "s5_alt" }},
		{"detach rule from group", func(x *config.Config) {
			x.Rules[1].Group = ""
			x.Rules[1].Action = "proxy"
			x.Rules[1].Proxy = "s5"
		}},
	}
	for _, tc := range mutations {
		cand := cloneCfg(c.cfg)
		tc.fn(cand)
		if rr := postConfigReq(t, h, c.testToken, cand); rr.Code != http.StatusForbidden {
			t.Fatalf("foreign mutation %q: got %d want 403 (%s)", tc.name, rr.Code, rr.Body.String())
		}
	}

	// Rollback of foreign rule alone returns 403 JSON with forbidden list.
	rr := doAPIReq(h, http.MethodPost, "", "", c.testToken, "", "/api/test/rules/rollback", `{"processes":["c:/TestApps/foreign.exe"]}`)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("rollback foreign rule: got %d want 403 (%s)", rr.Code, rr.Body.String())
	}
	var fbResp testRollbackResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &fbResp); err != nil {
		t.Fatal(err)
	}
	if fbResp.OK || len(fbResp.Forbidden) != 1 || len(fbResp.Removed) != 0 || len(fbResp.Restored) != 0 {
		t.Fatalf("unexpected 403 rollback payload: %+v", fbResp)
	}

	// Mixed rollback (owned + foreign) returns strict 403 without mutating owned rule.
	rrMix := doAPIReq(h, http.MethodPost, "", "", c.testToken, "", "/api/test/rules/rollback", `{"processes":["C:\\TestApps\\owned.exe","C:\\TestApps\\foreign.exe"]}`)
	if rrMix.Code != http.StatusForbidden {
		t.Fatalf("mixed rollback: got %d want 403 (%s)", rrMix.Code, rrMix.Body.String())
	}
	c.mu.Lock()
	stillHasOwned := len(c.cfg.Rules) == 3 && len(c.testRules) == 1
	c.mu.Unlock()
	if !stillHasOwned {
		t.Fatal("mixed rollback should not mutate config or ownership on 403")
	}

	// Non-existent rule in processes list is idempotent 200 no-op.
	rrMissing := doAPIReq(h, http.MethodPost, "", "", c.testToken, "", "/api/test/rules/rollback", `{"processes":["C:\\TestApps\\absent.exe"]}`)
	if rrMissing.Code != http.StatusOK {
		t.Fatalf("absent rule rollback: got %d (%s)", rrMissing.Code, rrMissing.Body.String())
	}
}

func TestTestRuleOwnershipRevokedOnUIEditOrBrokenReference(t *testing.T) {
	on := true
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	base := config.Default()
	base.Proxies = []config.Proxy{
		{Name: "s5", Type: "socks5", Address: "127.0.0.1:1080"},
		{Name: "s5_orig", Type: "socks5", Address: "127.0.0.1:1081"},
	}
	base.Rules = []config.Rule{
		{Enabled: &on, Process: `C:\TestApps\user_app.exe`, Action: "proxy", Proxy: "s5_orig"},
	}

	c := newTestOwnershipController(t, cfgPath, base)
	h := c.Handler()

	// testToken adds temp.exe and substitutes user_app.exe.
	step1 := cloneCfg(c.cfg)
	step1.Rules[0] = config.Rule{Enabled: &on, Process: `C:\TestApps\user_app.exe`, Action: "proxy", Proxy: "s5", KillSwitch: &on}
	step1.Rules = append(step1.Rules, config.Rule{Enabled: &on, Process: `C:\TestApps\temp.exe`, Action: "proxy", Proxy: "s5"})
	if rr := postConfigReq(t, h, c.testToken, step1); rr.Code != http.StatusOK {
		t.Fatalf("step1: got %d (%s)", rr.Code, rr.Body.String())
	}

	// UI edits temp.exe (explicitly enables KillSwitch=true) -> ownership revoked for temp.exe.
	uiEdit := cloneCfg(c.cfg)
	uiEdit.Rules[1].KillSwitch = &on
	if rr := postConfigReq(t, h, c.token, uiEdit); rr.Code != http.StatusOK {
		t.Fatalf("UI edit temp.exe: got %d (%s)", rr.Code, rr.Body.String())
	}

	// testToken can no longer roll back temp.exe.
	rr := doAPIReq(h, http.MethodPost, "", "", c.testToken, "", "/api/test/rules/rollback", `{"processes":["C:\\TestApps\\temp.exe"]}`)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("rollback UI-adopted rule: got %d want 403 (%s)", rr.Code, rr.Body.String())
	}

	// UI deletes s5_orig proxy (referenced by user_app.exe Originals) -> ownership revoked for user_app.exe.
	uiDropProxy := cloneCfg(c.cfg)
	uiDropProxy.Proxies = uiDropProxy.Proxies[:1]
	if rr := postConfigReq(t, h, c.token, uiDropProxy); rr.Code != http.StatusOK {
		t.Fatalf("UI drop proxy: got %d (%s)", rr.Code, rr.Body.String())
	}

	c.mu.Lock()
	ownedLeft := len(c.testRules)
	c.mu.Unlock()
	if ownedLeft != 0 {
		t.Fatalf("expected all ownership revoked, got %+v", c.testRules)
	}

	rr2 := doAPIReq(h, http.MethodPost, "", "", c.testToken, "", "/api/test/rules/rollback", `{"processes":["C:\\TestApps\\user_app.exe"]}`)
	if rr2.Code != http.StatusForbidden {
		t.Fatalf("rollback rule with deleted original proxy: got %d want 403 (%s)", rr2.Code, rr2.Body.String())
	}
}

func TestTestRuleRollbackSecurityChecks(t *testing.T) {
	c := newTestOwnershipController(t, filepath.Join(t.TempDir(), "config.json"), nil)
	h := c.Handler()

	// Missing token -> 403.
	if rr := doAPIReq(h, http.MethodPost, "127.0.0.1:5000", "", "", "application/json", "/api/test/rules/rollback", `{}`); rr.Code != http.StatusForbidden {
		t.Fatalf("missing token: got %d want 403", rr.Code)
	}
	// Wrong Host -> 403.
	if rr := doAPIReq(h, http.MethodPost, "evil.example:5000", "", c.testToken, "application/json", "/api/test/rules/rollback", `{}`); rr.Code != http.StatusForbidden {
		t.Fatalf("bad host: got %d want 403", rr.Code)
	}
	// Wrong Origin -> 403.
	if rr := doAPIReq(h, http.MethodPost, "127.0.0.1:5000", "http://evil.example", c.testToken, "application/json", "/api/test/rules/rollback", `{}`); rr.Code != http.StatusForbidden {
		t.Fatalf("bad origin: got %d want 403", rr.Code)
	}
	// GET method -> 403 for testToken.
	if rr := doAPIReq(h, http.MethodGet, "127.0.0.1:5000", "", c.testToken, "", "/api/test/rules/rollback", ""); rr.Code != http.StatusForbidden {
		t.Fatalf("GET rollback: got %d want 403", rr.Code)
	}
	// Disable AllowLocalTests -> 403 for testToken.
	offCfg := cloneCfg(c.cfg)
	offCfg.AllowLocalTests = false
	if rr := postConfigReq(t, h, c.token, offCfg); rr.Code != http.StatusOK {
		t.Fatalf("UI disable AllowLocalTests: got %d (%s)", rr.Code, rr.Body.String())
	}
	if rr := doAPIReq(h, http.MethodPost, "127.0.0.1:5000", "", c.testToken, "application/json", "/api/test/rules/rollback", `{}`); rr.Code != http.StatusForbidden {
		t.Fatalf("AllowLocalTests=false rollback: got %d want 403", rr.Code)
	}
	// Unknown JSON field returns 400 (does not silently roll back all).
	onCfg := cloneCfg(c.cfg)
	onCfg.AllowLocalTests = true
	if rr := postConfigReq(t, h, c.token, onCfg); rr.Code != http.StatusOK {
		t.Fatalf("UI enable AllowLocalTests: got %d", rr.Code)
	}
	if rr := doAPIReq(h, http.MethodPost, "127.0.0.1:5000", "", c.testToken, "application/json", "/api/test/rules/rollback", `{"process":["a.exe"]}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: got %d want 400", rr.Code)
	}
	// Verify testTokenAllowed reflects POST-only.
	if !testTokenAllowed(http.MethodPost, "/api/test/rules/rollback") {
		t.Fatal("testTokenAllowed(POST, /api/test/rules/rollback) = false, want true")
	}
	if testTokenAllowed(http.MethodGet, "/api/test/rules/rollback") {
		t.Fatal("testTokenAllowed(GET, /api/test/rules/rollback) = true, want false")
	}
}
