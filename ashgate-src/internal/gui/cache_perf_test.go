package gui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/logbuf"
	"ashgate/internal/process"
	"ashgate/internal/rubypass"
	"ashgate/internal/rules"
	"ashgate/internal/vless"
)

func TestBuiltinDomainsCount(t *testing.T) {
	want := len(rubypass.BuiltinDomains())
	if got := rubypass.BuiltinDomainsCount(); got != want {
		t.Fatalf("BuiltinDomainsCount() = %d, want %d", got, want)
	}
	allocs := testing.AllocsPerRun(100, func() {
		if rubypass.BuiltinDomainsCount() != want {
			t.Fatal("unexpected count")
		}
	})
	if allocs != 0 {
		t.Fatalf("BuiltinDomainsCount() allocs = %v, want 0", allocs)
	}
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	defer c.shutdown()
	if st := c.snapshot(); st.RUPreset.Domains != want {
		t.Fatalf("st.RUPreset.Domains = %d, want %d", st.RUPreset.Domains, want)
	}
}

func TestCfgCacheInvalidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	const app1 = `C:\Users\me\AppData\Local\Demo\app-1.0.0\demo.exe`
	const app2 = `C:\Tools\Plain\plain.exe`
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{{Name: "p1", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.Rules = []config.Rule{{
		Process:    app1,
		Action:     "proxy",
		Proxy:      "p1",
		Companions: []string{"helper1.exe"},
	}}

	c := newController(path, cfg, nil, hooks{})
	defer c.shutdown()

	st1 := c.snapshot()
	st2 := c.snapshot()
	if st1.Config != st2.Config {
		t.Fatal("expected repeated snapshot to reuse cached Config pointer")
	}
	k1 := ruleKey(app1)
	if st1.RuleMasks[k1] == "" {
		t.Fatalf("expected Squirrel mask for %q, got %+v", k1, st1.RuleMasks)
	}
	if members := st1.RuleMembers[k1]; len(members) != 1 || members[0].Name != "helper1.exe" {
		t.Fatalf("initial RuleMembers = %+v", members)
	}

	// Edit companion, rule, and proxy via replaceConfigCtx -> cfgGen increments.
	next := cloneCfg(cfg)
	next.Proxies = append(next.Proxies, config.Proxy{Name: "p2", Type: "socks5", Address: "127.0.0.1:1081"})
	next.Rules = []config.Rule{
		{
			Process:    app1,
			Action:     "proxy",
			Proxy:      "p2",
			Companions: []string{"helper2.exe"},
		},
		{
			Process:    app2,
			Action:     "proxy",
			Proxy:      "p1",
			Companions: []string{"extra.exe"},
		},
	}
	if err := c.replaceConfigCtx(context.Background(), next, nil, false); err != nil {
		t.Fatalf("replaceConfigCtx: %v", err)
	}

	st3 := c.snapshot()
	if st3.Config == st1.Config {
		t.Fatal("expected cfgCache invalidation after replaceConfigCtx")
	}
	if len(st3.Config.Proxies) != 2 {
		t.Fatalf("proxies count = %d, want 2", len(st3.Config.Proxies))
	}
	if members := st3.RuleMembers[k1]; len(members) != 1 || members[0].Name != "helper2.exe" {
		t.Fatalf("updated RuleMembers[%q] = %+v, want helper2.exe", k1, members)
	}
	k2 := ruleKey(app2)
	if members := st3.RuleMembers[k2]; len(members) != 1 || members[0].Name != "extra.exe" {
		t.Fatalf("added RuleMembers[%q] = %+v, want extra.exe", k2, members)
	}

	// Remove all rules and verify cache reflects removal immediately.
	emptyRules := cloneCfg(next)
	emptyRules.Rules = nil
	if err := c.replaceConfigCtx(context.Background(), emptyRules, nil, false); err != nil {
		t.Fatalf("replaceConfigCtx(emptyRules): %v", err)
	}
	st4 := c.snapshot()
	if len(st4.RuleMembers) != 0 || len(st4.RuleMasks) != 0 {
		t.Fatalf("expected empty RuleMembers and RuleMasks, got %+v / %+v", st4.RuleMembers, st4.RuleMasks)
	}
}

func TestCfgCacheMasksAllSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	const (
		s5Pass    = "s5-secret-pass"
		s5Local   = "s5-local-pass"
		vLink     = "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?encryption=none&security=reality&type=xhttp&sni=www.microsoft.com&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=ab12#VL"
		vUUID     = "11111111-1111-1111-1111-111111111111"
		vPBK      = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
		vSID      = "ab12"
		vLocal    = "vl-local-pass"
		subSealed = "sealed-dpapi-blob"
	)
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{
		{
			Name:      "S5",
			Type:      "socks5",
			Address:   "127.0.0.1:1080",
			Username:  "user",
			Password:  s5Pass,
			LocalPass: s5Local,
		},
		{
			Name:      "VL",
			Type:      "vless",
			Address:   "203.0.113.10:443",
			Link:      vLink,
			LocalUser: "lu",
			LocalPass: vLocal,
			VLESS: &vless.Params{
				UUID:      vUUID,
				Network:   "xhttp",
				Security:  "reality",
				SNI:       "www.microsoft.com",
				PublicKey: vPBK,
				ShortID:   vSID,
			},
		},
		{
			Name: "SubProxy",
			Type: "vless",
			Sub:  &config.Subscription{Sealed: subSealed, Count: 1, Host: "sub.example"},
		},
	}

	c := newController(path, cfg, nil, hooks{})
	defer c.shutdown()
	c.mu.Lock()
	c.bridgeSt["VL"] = vless.Status{Up: true, PubPass: "bridge-pub-secret"}
	c.mu.Unlock()

	checkState := func(label string, st stateView, expectBridgePubPass bool) {
		t.Helper()
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatalf("%s marshal: %v", label, err)
		}
		js := string(raw)
		for _, secret := range []string{s5Pass, s5Local, vLink, vUUID, vPBK, vSID, vLocal, subSealed, "bridge-pub-secret"} {
			if strings.Contains(js, secret) {
				t.Fatalf("%s leaked secret %q in state JSON", label, secret)
			}
		}
		if st.Config.Proxies[0].Password != config.MaskedSecret || st.Config.Proxies[0].LocalPass != config.MaskedSecret {
			t.Fatalf("%s S5 secrets not masked: %+v", label, st.Config.Proxies[0])
		}
		v := st.Config.Proxies[1]
		if v.Link != config.MaskedSecret || v.LocalPass != config.MaskedSecret ||
			v.VLESS.UUID != config.MaskedSecret || v.VLESS.PublicKey != config.MaskedSecret || v.VLESS.ShortID != config.MaskedSecret {
			t.Fatalf("%s VL secrets not masked: %+v / %+v", label, v, v.VLESS)
		}
		if st.Config.Proxies[2].Sub == nil || st.Config.Proxies[2].Sub.Sealed != "" {
			t.Fatalf("%s Sub.Sealed not cleared: %+v", label, st.Config.Proxies[2].Sub)
		}
		if expectBridgePubPass && st.Bridges["VL"].PubPass != config.MaskedSecret {
			t.Fatalf("%s bridge PubPass = %q, want MaskedSecret", label, st.Bridges["VL"].PubPass)
		}
		for bName, bSt := range st.Bridges {
			if bSt.PubPass != "" && bSt.PubPass != config.MaskedSecret {
				t.Fatalf("%s bridge %q PubPass leaked: %q", label, bName, bSt.PubPass)
			}
		}
	}

	// First read and repeated cached read via HTTP /api/state.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
		req.Host = "127.0.0.1:5000"
		req.Header.Set(tokenHeader, c.token)
		rr := httptest.NewRecorder()
		c.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/state #%d: %d %s", i, rr.Code, rr.Body.String())
		}
		var st stateView
		if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
			t.Fatalf("unmarshal #%d: %v", i, err)
		}
		checkState("http-state", st, true)
	}

	// Edit & rename proxy keeping MaskedSecret placeholders, then immediately read /api/state.
	next := cloneCfg(c.snapshot().Config)
	next.Proxies[1].Name = "VL-Renamed"
	next.Proxies[1].Address = "203.0.113.11:443"
	payload, _ := json.Marshal(map[string]any{
		"config":         next,
		"renamedProxies": map[string]string{"VL-Renamed": "VL"},
	})
	code, resp := apiPost(t, c, "/api/config", string(payload))
	if code != http.StatusOK {
		t.Fatalf("POST /api/config: %d %s", code, resp)
	}

	stAfter := c.snapshot()
	if stAfter.Config.Proxies[1].Name != "VL-Renamed" {
		t.Fatalf("renamed proxy = %q, want VL-Renamed", stAfter.Config.Proxies[1].Name)
	}
	// Reset bridgeSt key for checkState after rename or check Config directly.
	c.mu.Lock()
	liveVL, ok := c.cfg.ProxyByName("VL-Renamed")
	c.mu.Unlock()
	if !ok || liveVL.Link != vLink || liveVL.LocalPass != vLocal || liveVL.VLESS.UUID != vUUID {
		t.Fatalf("live c.cfg lost restored secrets after rename: %+v", liveVL)
	}
	checkState("after-rename", stAfter, false)
}

func TestRefreshAutoNonBlocking(t *testing.T) {
	var calls atomic.Int32
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{
		autostart: func() (bool, error) {
			calls.Add(1)
			time.Sleep(150 * time.Millisecond)
			return true, nil
		},
	})
	defer c.shutdown()

	start := time.Now()
	st := c.snapshot()
	elapsed := time.Since(start)
	if elapsed >= 50*time.Millisecond {
		t.Fatalf("first snapshot() blocked for %v, want < 50ms", elapsed)
	}
	if st.Autostart {
		t.Fatal("first snapshot() should return before slow autostart finishes")
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c.snapshot().Autostart {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !c.snapshot().Autostart {
		t.Fatal("Autostart did not become true asynchronously")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("autostart hook calls = %d, want 1", got)
	}
}

func TestStateViewGatesRefreshAlive(t *testing.T) {
	oldSnap := snapshotProcs
	defer func() { snapshotProcs = oldSnap }()

	var scans atomic.Int32
	snapshotProcs = func() []rules.Process {
		scans.Add(1)
		return []rules.Process{{Name: "app.exe", Path: `C:\Apps\app.exe`, PID: 10}}
	}

	cfg := config.Default()
	cfg.Rules = []config.Rule{{Process: "app", Action: "direct"}}
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{
		visible: func() bool { return true },
	})
	defer c.shutdown()

	callState := func(query string) stateView {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/state"+query, nil)
		req.Host = "127.0.0.1:5000"
		req.Header.Set(tokenHeader, c.token)
		rr := httptest.NewRecorder()
		c.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/state%s: %d %s", query, rr.Code, rr.Body.String())
		}
		var st stateView
		if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return st
	}

	for _, view := range []string{"proxies", "log", "settings"} {
		callState("?view=" + view)
	}
	time.Sleep(40 * time.Millisecond)
	if got := scans.Load(); got != 0 {
		t.Fatalf("non-rules views triggered %d alive scans, want 0", got)
	}

	waitScans := func(want int32) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			c.mu.Lock()
			busy := c.aliveBusy
			c.mu.Unlock()
			if scans.Load() >= want && !busy {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("scans = %d, want >= %d", scans.Load(), want)
	}

	callState("?view=rules")
	waitScans(1)
	if st := callState("?view=proxies"); !st.Alive["app"] {
		t.Fatalf("cached Alive lost on view=proxies: %+v", st.Alive)
	}

	// Reset aliveAt so the next rules/default request triggers a fresh scan.
	c.mu.Lock()
	c.aliveAt = time.Time{}
	c.mu.Unlock()

	callState("")
	waitScans(2)
}

func TestIconCacheSingleflightAndLiveProcs(t *testing.T) {
	oldPNG, oldRun, oldInst, oldLook, oldStat := iconPNG, listRunning, listInstalled, lookPath, statFile
	defer func() {
		iconPNG, listRunning, listInstalled, lookPath, statFile = oldPNG, oldRun, oldInst, oldLook, oldStat
	}()

	var pngCalls atomic.Int32
	gate := make(chan struct{})
	var gateOnce sync.Once
	iconPNG = func(p string) ([]byte, error) {
		pngCalls.Add(1)
		time.Sleep(40 * time.Millisecond)
		return []byte("png:" + p), nil
	}
	listRunning = func() ([]process.App, error) {
		return []process.App{{Name: "app.exe", Path: `C:\Apps\app.exe`}}, nil
	}
	listInstalled = func() []process.Installed { return nil }
	lookPath = func(string) (string, error) { return "", context.DeadlineExceeded }
	statFile = func(string) (os.FileInfo, error) { return nil, context.DeadlineExceeded }

	cache := &iconCache{m: map[string]iconEntry{}}
	const workers = 10
	results := make([][]byte, workers)
	oks := make([]bool, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			gateOnce.Do(func() { close(gate) })
			<-gate
			results[idx], oks[idx] = cache.get("app.exe")
		}(i)
	}
	wg.Wait()

	if got := pngCalls.Load(); got != 1 {
		t.Fatalf("iconPNG calls = %d, want 1 under singleflight", got)
	}
	want := []byte(`png:C:\Apps\app.exe`)
	for i := 0; i < workers; i++ {
		if !oks[i] || !bytes.Equal(results[i], want) {
			t.Fatalf("worker %d = (%q, %v), want (%q, true)", i, results[i], oks[i], want)
		}
	}

	// getWithProcs uses supplied liveProcs without calling listRunning.
	var runCalls atomic.Int32
	listRunning = func() ([]process.App, error) {
		runCalls.Add(1)
		return nil, nil
	}
	iconPNG = func(p string) ([]byte, error) {
		if p == "" {
			return nil, context.DeadlineExceeded
		}
		return []byte("png:" + p), nil
	}
	cache2 := &iconCache{m: map[string]iconEntry{}}
	procs := []rules.Process{{Name: "myapp.exe", Path: `C:\Apps\MyApp\myapp.exe`}}
	png, ok := cache2.getWithProcs("myapp", procs)
	if !ok || string(png) != `png:C:\Apps\MyApp\myapp.exe` {
		t.Fatalf("getWithProcs = (%q, %v)", png, ok)
	}
	if got := runCalls.Load(); got != 0 {
		t.Fatalf("listRunning calls = %d, want 0 when liveProcs hits", got)
	}

	// Verify /api/icon consults c.liveProcs without calling listRunning.
	icons = &iconCache{m: map[string]iconEntry{}}
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	defer c.shutdown()
	c.mu.Lock()
	c.liveProcs = procs
	c.mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/api/icon?path=myapp&t="+c.token, nil)
	req.Host = "127.0.0.1:5000"
	rr := httptest.NewRecorder()
	c.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || rr.Body.String() != `png:C:\Apps\MyApp\myapp.exe` {
		t.Fatalf("GET /api/icon = %d %q", rr.Code, rr.Body.String())
	}
	if got := runCalls.Load(); got != 0 {
		t.Fatalf("listRunning calls via /api/icon = %d, want 0", got)
	}
}

func TestSnapshotCacheRaceStress(t *testing.T) {
	oldSnap := snapshotProcs
	oldPNG, oldRun, oldInst := iconPNG, listRunning, listInstalled
	defer func() {
		snapshotProcs = oldSnap
		iconPNG, listRunning, listInstalled = oldPNG, oldRun, oldInst
	}()

	snapshotProcs = func() []rules.Process {
		return []rules.Process{
			{Name: "app.exe", Path: `C:\Apps\app.exe`, PID: 10},
			{Name: "helper.exe", Path: `C:\Apps\helper.exe`, PID: 11, PPID: 10},
		}
	}
	iconPNG = func(p string) ([]byte, error) {
		if p == "" {
			return nil, context.DeadlineExceeded
		}
		return []byte("icon:" + p), nil
	}
	listRunning = func() ([]process.App, error) { return nil, nil }
	listInstalled = func() []process.Installed { return nil }

	logs, err := logbuf.New(32, "")
	if err != nil {
		t.Fatal(err)
	}
	logs.Add(logbuf.Event{Process: "app.exe", Status: "open"})

	path := filepath.Join(t.TempDir(), "config.json")
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{{Name: "p1", Type: "socks5", Address: "127.0.0.1:1080", Password: "secret"}}
	cfg.Rules = []config.Rule{{Process: `C:\Apps\app.exe`, Action: "proxy", Proxy: "p1", Companions: []string{"helper.exe"}}}

	c := newController(path, cfg, logs, hooks{visible: func() bool { return true }})
	defer c.shutdown()

	cache := &iconCache{m: map[string]iconEntry{}}
	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Readers calling snapshotSince / snapshotFor.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					var st stateView
					switch id % 3 {
					case 0:
						st = c.snapshotSince(0)
					case 1:
						st = c.snapshotFor(0, false)
					default:
						st = c.snapshotFor(0, true)
					}
					if st.Config == nil || len(st.Config.Proxies) == 0 || st.Config.Proxies[0].Password != config.MaskedSecret {
						t.Errorf("invalid/unmasked snapshot config: %+v", st.Config)
						return
					}
				}
			}
		}(i)
	}

	// Config mutator incrementing cfgGen.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 15; i++ {
			next := cloneCfg(cfg)
			if i%2 == 1 {
				next.Rules[0].Companions = []string{"helper.exe", "extra.exe"}
			}
			_ = c.replaceConfigCtx(context.Background(), next, nil, false)
			time.Sleep(2 * time.Millisecond)
		}
	}()

	// RefreshAlive driver.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				c.mu.Lock()
				c.aliveAt = time.Time{}
				c.mu.Unlock()
				c.refreshAlive()
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()

	// Concurrent iconCache lookups.
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			procs := []rules.Process{{Name: "app.exe", Path: `C:\Apps\app.exe`}}
			for {
				select {
				case <-stop:
					return
				default:
					key := "app.exe"
					if id%2 == 1 {
						key = "missing.exe"
					}
					cache.getWithProcs(key, procs)
				}
			}
		}(i)
	}

	time.Sleep(120 * time.Millisecond)
	close(stop)
	wg.Wait()
}
