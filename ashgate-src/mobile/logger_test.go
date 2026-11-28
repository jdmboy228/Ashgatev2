package mobile

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"ashgate/internal/mobilecfg"
)

type capturedLog struct {
	level    string
	category string
	message  string
	ctx      string
}

type captureSink struct {
	mu   sync.Mutex
	got  []capturedLog
	boom bool
}

func (c *captureSink) OnLog(level string, category string, message string, ctxJSON string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, capturedLog{level: level, category: category, message: message, ctx: ctxJSON})
	if c.boom {
		panic("sink panics")
	}
}

func (c *captureSink) events() []capturedLog {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]capturedLog(nil), c.got...)
}

func (c *captureSink) reset() {
	c.mu.Lock()
	c.got = nil
	c.mu.Unlock()
}

// resetLogger restores the package logging state after a test.
func resetLogger(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		SetLogger(nil)
		SetLogLevel("INFO")
		mu.Lock()
		activeProfile = mobilecfg.Profile{}
		logProfile = mobilecfg.Profile{}
		mu.Unlock()
	})
}

func TestLoggerMaskHost(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"1.2.3.4", "1.2.***.4"},
		{"1.2.3.4:443", "1.2.***.4:443"},
		{"2001:db8::1", "2001:***"},
		{"[2001:db8::1]:443", "[2001:***]:443"},
		{"example.com", "ex***.com"},
		{"example.com:8443", "ex***.com:8443"},
		{"api.example.com", "ap***.com"},
		{"localhost", "lo***"},
		{"1.2.***.4", "1.2.***.4"}, // already masked
	}
	for _, c := range cases {
		if got := maskHost(c.in); got != c.want {
			t.Errorf("maskHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestLoggerLevelFilter(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)

	SetLogLevel("warn")
	emitLog("DEBUG", "NET", "hidden", nil)
	emitLog("INFO", "NET", "hidden", nil)
	if got := sink.events(); len(got) != 0 {
		t.Fatalf("INFO/DEBUG passed at WARN: %+v", got)
	}
	emitLog("WARN", "NET", "shown", map[string]any{"n": 1})
	emitLog("ERROR", "NET", "shown", nil)
	got := sink.events()
	if len(got) != 2 || got[0].level != "WARN" || got[1].level != "ERROR" {
		t.Fatalf("levels = %+v, want WARN and ERROR", got)
	}
	if got[0].ctx != `{"n":"1"}` {
		t.Errorf("ctx = %q, want %q", got[0].ctx, `{"n":"1"}`)
	}

	sink.reset()
	SetLogLevel("DEBUG")
	emitLog("DEBUG", "ROUTING", "route decision", nil)
	if got := sink.events(); len(got) != 1 || got[0].category != "ROUTING" || got[0].ctx != "{}" {
		t.Fatalf("DEBUG event = %+v", got)
	}

	// Unknown names fall back to INFO.
	SetLogLevel("nonsense")
	sink.reset()
	emitLog("DEBUG", "NET", "hidden", nil)
	emitLog("INFO", "NET", "shown", nil)
	if got := sink.events(); len(got) != 1 || got[0].message != "shown" {
		t.Fatalf("after unknown level = %+v", got)
	}
}

func TestLoggerMasksSecrets(t *testing.T) {
	resetLogger(t)
	const uuid = "11111111-2222-4333-8444-555555555555"
	const pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const link = "vless://" + uuid + "@server.example:8443?type=xhttp&security=reality&pbk=" + pbk +
		"&sid=ab12&sni=www.example.org&path=%2Fapi#Test"
	p := mobilecfg.Profile{Kind: mobilecfg.KindVLESS, Name: "Test", Link: link}
	secretProxy := mobilecfg.Profile{Kind: mobilecfg.KindSOCKS5, Host: "192.0.2.10", Port: 1080, User: "login1", Pass: "secretpass"}

	mu.Lock()
	activeProfile = p
	mu.Unlock()

	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	emitLog("ERROR", "VPN", "tunnel failed for "+uuid+" via "+link, map[string]any{
		"error": "reality key " + pbk + " from server.example",
		"dest":  "server.example:8443",
	})

	got := sink.events()
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	forbidden := []string{
		uuid, strings.ReplaceAll(uuid, "-", ""), pbk, "server.example", "/api", "vless://1111",
	}
	for _, ev := range got {
		blob := ev.message + " " + ev.ctx
		for _, secret := range forbidden {
			if strings.Contains(blob, secret) {
				t.Fatalf("secret %q leaked in %q", secret, blob)
			}
		}
		if !json.Valid([]byte(ev.ctx)) {
			t.Fatalf("ctx is not JSON: %q", ev.ctx)
		}
	}

	// Секреты прокси-профиля маскируются, когда он активен.
	mu.Lock()
	activeProfile = secretProxy
	mu.Unlock()
	sink.reset()
	emitLog("WARN", "NET", "proxy login1 secretpass at 192.0.2.10:1080", nil)
	got = sink.events()
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	for _, secret := range []string{"login1", "secretpass", "192.0.2.10"} {
		if strings.Contains(got[0].message, secret) {
			t.Fatalf("proxy secret %q leaked in %q", secret, got[0].message)
		}
	}
}

func TestLoggerMasksBareUUID(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")
	const uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	emitLog("ERROR", "NET", "worker "+uuid+" stopped", nil)
	got := sink.events()
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	if strings.Contains(got[0].message, uuid) {
		t.Fatalf("UUID leaked: %q", got[0].message)
	}
}

func TestLoggerWithoutSink(t *testing.T) {
	resetLogger(t)
	SetLogger(nil)
	// Ни один из путей не должен паниковать без sink.
	emitLog("ERROR", "VPN", "x", nil)
	emitLog("DEBUG", "ROUTING", "y", map[string]any{"a": "b"})
	SetLogLevel("VERBOSE")
	emitLog("VERBOSE", "NET", "z", nil)
	SetLogger(nil)
}

func TestLoggerSinkPanicIsContained(t *testing.T) {
	resetLogger(t)
	SetLogger(&captureSink{boom: true})
	emitLog("ERROR", "VPN", "boom", nil)
	// Дошли сюда — паника колбэка не вышла наружу.
}
