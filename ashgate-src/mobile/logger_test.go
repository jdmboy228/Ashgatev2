package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"ashgate/internal/logging"
	"ashgate/internal/mobilecfg"
	"ashgate/internal/vless"
)

type capturedLog struct {
	level     string
	component string
	event     string
	message   string
	ctx       string
}

type captureSink struct {
	mu   sync.Mutex
	got  []capturedLog
	boom bool
}

func (c *captureSink) OnLog(level string, component string, event string, message string, ctxJSON string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, capturedLog{level: level, component: component, event: event, message: message, ctx: ctxJSON})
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

func decodeCtx(t *testing.T, ctx string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(ctx), &m); err != nil {
		t.Fatalf("ctx %q is not JSON: %v", ctx, err)
	}
	return m
}

func TestMaskHostDelegatesToMaskServerAddr(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"203.0.113.10", "203.0.*.*"},
		{"203.0.113.10:443", "203.0.*.*:443"},
		{"2001:db8::1", "2001:db8:*:*"},
		{"[2001:db8::1]:443", "[2001:db8:*:*]:443"},
		{"vpn-node1.example.com", "v***.example.com"},
		{"vpn-node1.example.com:443", "v***.example.com:443"},
		{"myhost", "m***"},
		{"127.0.0.1:8080", "127.0.0.1:8080"}, // loopback stays readable
		{"192.168.1.5", "192.168.1.5"},       // private stays readable
	}
	for _, c := range cases {
		if got := maskHost(c.in); got != c.want {
			t.Errorf("maskHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestLoggerLevelFilteringAndSchema(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)

	SetLogLevel("warn")
	emitLog("DEBUG", "net", "net.lost", "hidden", nil)
	emitLog("INFO", "net", "net.lost", "hidden", nil)
	if got := sink.events(); len(got) != 0 {
		t.Fatalf("INFO/DEBUG passed at WARN: %+v", got)
	}
	emitLog("WARN", "net", logging.EventNetLost, "shown", map[string]any{"n": 1})
	emitLog("ERROR", "net", logging.EventNetLost, "shown", nil)
	got := sink.events()
	if len(got) != 2 || got[0].level != "WARN" || got[1].level != "ERROR" {
		t.Fatalf("levels = %+v, want WARN and ERROR", got)
	}
	if got[0].component != "net" || got[0].event != logging.EventNetLost {
		t.Fatalf("schema fields = %+v", got[0])
	}
	if got[0].ctx != `{"n":1}` {
		t.Errorf("ctx = %q, want %q (number must stay a number)", got[0].ctx, `{"n":1}`)
	}

	// VERBOSE is an alias of DEBUG, both on the filter and on the wire.
	sink.reset()
	SetLogLevel("VERBOSE")
	emitLog("VERBOSE", "app", logging.EventAppForeground, "verbose", nil)
	if got := sink.events(); len(got) != 1 || got[0].level != "DEBUG" {
		t.Fatalf("VERBOSE event = %+v, want level DEBUG", got)
	}

	// WARNING is an alias of WARN.
	SetLogLevel("WARNING")
	sink.reset()
	emitLog("WARNING", "app", logging.EventAppForeground, "warned", nil)
	if got := sink.events(); len(got) != 1 || got[0].level != "WARN" {
		t.Fatalf("WARNING event = %+v, want level WARN", got)
	}

	// Unknown names fall back to INFO.
	SetLogLevel("nonsense")
	sink.reset()
	emitLog("DEBUG", "net", "net.lost", "hidden", nil)
	emitLog("INFO", "net", "net.lost", "shown", nil)
	if got := sink.events(); len(got) != 1 || got[0].message != "shown" {
		t.Fatalf("after unknown level = %+v", got)
	}
}

func TestLoggerMasksSecrets(t *testing.T) {
	resetLogger(t)
	const uuid = "11111111-2222-4333-8444-555555555555"
	const pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const link = "vless://" + uuid + "@server.example.com:8443?type=xhttp&security=reality&pbk=" + pbk +
		"&sid=ab12&sni=www.example.com&path=%2Fapi#Test"
	p := mobilecfg.Profile{Kind: mobilecfg.KindVLESS, Name: "Test", Link: link}
	secretProxy := mobilecfg.Profile{Kind: mobilecfg.KindSOCKS5, Host: "203.0.113.10", Port: 1080, User: "login1", Pass: "secretpass"}

	mu.Lock()
	activeProfile = p
	mu.Unlock()

	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	emitLog("ERROR", "tunnel", logging.EventTunnelConnectFailed, "tunnel failed for "+uuid+" via "+link, map[string]any{
		"err":         "reality key " + pbk + " from server.example.com",
		"dst":         "server.example.com:8443",
		"duration_ms": int64(12),
	})

	got := sink.events()
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	forbidden := []string{
		uuid, strings.ReplaceAll(uuid, "-", ""), pbk, "server.example.com", "/api", "vless://1111",
	}
	for _, ev := range got {
		blob := ev.message + " " + ev.ctx
		for _, secret := range forbidden {
			if strings.Contains(blob, secret) {
				t.Fatalf("secret %q leaked in %q", secret, blob)
			}
		}
		if ev.component != "tunnel" || ev.event != logging.EventTunnelConnectFailed {
			t.Fatalf("schema fields = %+v", ev)
		}
		if !json.Valid([]byte(ev.ctx)) {
			t.Fatalf("ctx is not JSON: %q", ev.ctx)
		}
		if got := decodeCtx(t, ev.ctx)["duration_ms"]; got != float64(12) {
			t.Fatalf("duration_ms = %v, want 12", got)
		}
	}

	// Секреты прокси-профиля маскируются, когда он активен.
	mu.Lock()
	activeProfile = secretProxy
	mu.Unlock()
	sink.reset()
	emitLog("WARN", "network", logging.EventNetLost, "proxy login1 secretpass at 203.0.113.10:1080", nil)
	got = sink.events()
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	for _, secret := range []string{"login1", "secretpass", "203.0.113.10"} {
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
	emitLog("ERROR", "network", logging.EventNetLost, "worker "+uuid+" stopped", nil)
	got := sink.events()
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	if strings.Contains(got[0].message, uuid) {
		t.Fatalf("UUID leaked: %q", got[0].message)
	}
}

func TestLoggerFieldTypesPreserved(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	err := fmt.Errorf("dial: %w", context.DeadlineExceeded)
	fields := addErrorFields(map[string]any{
		"duration_ms": int64(42),
		"port":        443,
		"ok":          true,
		"tags":        []string{"a", "b"},
	}, err)
	emitLog("ERROR", "tunnel", logging.EventTunnelConnectFailed, "boom", fields)

	got := sink.events()
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	m := decodeCtx(t, got[0].ctx)
	if m["duration_ms"] != float64(42) {
		t.Fatalf("duration_ms = %v (%T), want 42", m["duration_ms"], m["duration_ms"])
	}
	if m["port"] != float64(443) {
		t.Fatalf("port = %v, want 443", m["port"])
	}
	if m["ok"] != true {
		t.Fatalf("ok = %v, want true", m["ok"])
	}
	tags, ok := m["tags"].([]any)
	if !ok || len(tags) != 2 || tags[0] != "a" || tags[1] != "b" {
		t.Fatalf("tags = %#v, want [a b]", m["tags"])
	}
	if m["err_code"] != "ctx:deadline" {
		t.Fatalf("err_code = %v, want ctx:deadline", m["err_code"])
	}
	if s, _ := m["err_type"].(string); s == "" {
		t.Fatalf("err_type missing: %v", m)
	}
	chain, ok := m["err_chain"].([]any)
	if !ok || len(chain) < 2 {
		t.Fatalf("err_chain = %#v, want at least 2 entries", m["err_chain"])
	}
	if !strings.Contains(fmt.Sprint(chain[0]), "dial:") {
		t.Fatalf("err_chain[0] = %v", chain[0])
	}
}

func TestErrorFieldsCodes(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"cancel", fmt.Errorf("x: %w", context.Canceled), "ctx:canceled"},
		{"deadline", fmt.Errorf("x: %w", context.DeadlineExceeded), "ctx:deadline"},
		{"errno", fmt.Errorf("open: %w", syscall.Errno(2)), "errno:2"},
		{"timeout", fmt.Errorf("dial: %w", timeoutError{}), "net:timeout"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fields := errorFields(c.err)
			if got := fields["err_code"]; got != c.want {
				t.Fatalf("err_code = %v, want %q", got, c.want)
			}
			if s, _ := fields["err"].(string); s == "" {
				t.Fatal("err missing")
			}
		})
	}
	if got := errorFields(nil); got != nil {
		t.Fatalf("errorFields(nil) = %v", got)
	}
}

// TestErrorFieldsExplainedError keeps the cause visible after Explain wraps it
// in a Russian message: err_code and err_type describe the dial error, while
// err_chain carries both the explanation and the cause.
func TestErrorFieldsExplainedError(t *testing.T) {
	cause := &net.OpError{
		Op:   "dial",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 443},
		Err:  syscall.ECONNREFUSED,
	}
	explained := vless.Explain(cause)
	if explained.Error() != "VLESS: сервер отклонил соединение" {
		t.Fatalf("Explain = %q", explained.Error())
	}
	fields := errorFields(explained)
	wantCode := "errno:" + strconv.FormatUint(uint64(syscall.ECONNREFUSED), 10)
	if got := fields["err_code"]; got != wantCode {
		t.Fatalf("err_code = %v, want %q", got, wantCode)
	}
	if got := fields["err_type"]; got != "*net.OpError" {
		t.Fatalf("err_type = %v, want *net.OpError", got)
	}
	chain, ok := fields["err_chain"].([]string)
	if !ok || len(chain) < 2 {
		t.Fatalf("err_chain = %#v, want at least 2 entries", fields["err_chain"])
	}
	if !strings.Contains(chain[0], "VLESS: сервер отклонил соединение") {
		t.Fatalf("err_chain[0] = %q", chain[0])
	}
	// Block C masks hosts in err_chain: the dial address is partially hidden.
	if want := logging.MaskHostsInText(cause.Error()); !strings.Contains(chain[1], want) {
		t.Fatalf("err_chain[1] = %q, want the masked dial error %q", chain[1], want)
	}

	deadline := vless.Explain(fmt.Errorf("dial: %w", context.DeadlineExceeded))
	if got := errorFields(deadline)["err_code"]; got != "ctx:deadline" {
		t.Fatalf("deadline err_code = %v, want ctx:deadline", got)
	}
}

// TestErrorFieldsErrnoClasses pins the errno codes the Android bridge reports
// for the two network failures Explain now separates. It also records the
// existing priority: syscall.Errno is checked before net.Error.Timeout(), so a
// timeout errno yields errno:<N> rather than net:timeout. That order is kept.
func TestErrorFieldsErrnoClasses(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.ECONNREFUSED, syscall.ENETUNREACH, syscall.EHOSTUNREACH} {
		want := "errno:" + strconv.FormatUint(uint64(errno), 10)
		got := errorFields(fmt.Errorf("dial: %w", errno))["err_code"]
		if got != want {
			t.Fatalf("err_code(%v) = %v, want %q", errno, got, want)
		}
	}
	wantTimeoutErrno := "errno:" + strconv.FormatUint(uint64(syscall.ETIMEDOUT), 10)
	if got := errorFields(fmt.Errorf("dial: %w", syscall.ETIMEDOUT))["err_code"]; got != wantTimeoutErrno {
		t.Fatalf("timeout errno = %v, want %q before net:timeout", got, wantTimeoutErrno)
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// TestErrorFieldsMasksHostsInText checks that err and every err_chain entry
// are host-masked: block B keeps the unwrapped causes (and their raw dial
// addresses) in err_chain, so that field needs MaskHostsInText too.
func TestErrorFieldsMasksHostsInText(t *testing.T) {
	resetLogger(t)
	cause := &net.OpError{
		Op:   "dial",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 443},
		Err:  syscall.ECONNREFUSED,
	}
	outer := fmt.Errorf("lookup vpn-node.example.com: %w", cause)
	fields := errorFields(outer)

	errText, _ := fields["err"].(string)
	for _, raw := range []string{"203.0.113.10", "vpn-node.example.com"} {
		if strings.Contains(errText, raw) {
			t.Fatalf("err leaked %q: %q", raw, errText)
		}
	}
	if !strings.Contains(errText, "203.0.*.*:443") || !strings.Contains(errText, "v***.example.com") {
		t.Fatalf("err not host-masked: %q", errText)
	}

	chain, ok := fields["err_chain"].([]string)
	if !ok || len(chain) < 2 {
		t.Fatalf("err_chain = %#v, want at least 2 entries", fields["err_chain"])
	}
	joined := strings.Join(chain, "\n")
	for _, raw := range []string{"203.0.113.10", "vpn-node.example.com"} {
		if strings.Contains(joined, raw) {
			t.Fatalf("err_chain leaked %q: %q", raw, joined)
		}
	}
	if !strings.Contains(joined, "203.0.*.*:443") {
		t.Fatalf("err_chain not host-masked: %q", joined)
	}
}

// TestErrorFieldsDoesNotDoubleMaskHosts keeps an already masked address and
// domain intact through errorFields.
func TestErrorFieldsDoesNotDoubleMaskHosts(t *testing.T) {
	resetLogger(t)
	const text = "already 203.0.*.*:443 and v***.example.com"
	fields := errorFields(errors.New(text))
	if got := fields["err"]; got != text {
		t.Fatalf("err = %q, want unchanged %q", got, text)
	}
	for _, entry := range fields["err_chain"].([]string) {
		if entry != text {
			t.Fatalf("err_chain entry = %q, want unchanged %q", entry, text)
		}
	}
}

// TestLoggerErrChainMaskedThroughEmitLog runs the whole bridge path: the
// masked err and err_chain must survive sanitizeFields unchanged (no second
// pass that would turn 203.0.*.* into 2***.0.*.*).
func TestLoggerErrChainMaskedThroughEmitLog(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	cause := fmt.Errorf("dial tcp 203.0.113.10:443: i/o timeout")
	outer := fmt.Errorf("lookup vpn-node.example.com: %w", cause)
	emitLog("ERROR", "tunnel", logging.EventTunnelConnectFailed, "failed", errorFields(outer))

	got := sink.events()
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	m := decodeCtx(t, got[0].ctx)
	errText, _ := m["err"].(string)
	if strings.Contains(errText, "203.0.113.10") || strings.Contains(errText, "vpn-node.example.com") {
		t.Fatalf("err leaked an address: %q", errText)
	}
	if !strings.Contains(errText, "203.0.*.*:443") {
		t.Fatalf("err = %q, want 203.0.*.*:443", errText)
	}

	chain, ok := m["err_chain"].([]any)
	if !ok || len(chain) < 2 {
		t.Fatalf("err_chain = %#v, want at least 2 entries", m["err_chain"])
	}
	var entries []string
	for _, e := range chain {
		entries = append(entries, fmt.Sprint(e))
	}
	joined := strings.Join(entries, "\n")
	for _, raw := range []string{"203.0.113.10", "vpn-node.example.com", "2***.0"} {
		if strings.Contains(joined, raw) {
			t.Fatalf("err_chain has %q: %q", raw, joined)
		}
	}
	if !strings.Contains(joined, "203.0.*.*:443") {
		t.Fatalf("err_chain = %q, want 203.0.*.*:443", joined)
	}
}

func TestLoggerWithoutSink(t *testing.T) {
	resetLogger(t)
	SetLogger(nil)
	// Ни один из путей не должен паниковать без sink.
	emitLog("ERROR", "tunnel", logging.EventTunnelConnectFailed, "x", nil)
	emitLog("DEBUG", "routing", logging.EventRoutingDecision, "y", map[string]any{"a": "b"})
	SetLogLevel("VERBOSE")
	emitLog("VERBOSE", "network", logging.EventNetLost, "z", nil)
	SetLogger(nil)
}

func TestLoggerSinkPanicIsContained(t *testing.T) {
	resetLogger(t)
	SetLogger(&captureSink{boom: true})
	emitLog("ERROR", "tunnel", logging.EventTunnelConnectFailed, "boom", nil)
	// Дошли сюда — паника колбэка не вышла наружу.
}

func TestSanitizeFieldsDoesNotDoubleMask(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	emitLog("DEBUG", "dns", logging.EventDNSQueryProxy, "query", map[string]any{
		"server": "8.8.*.*", // already masked by the Xray observer
		"name":   "e***.com",
		"dst":    "203.0.*.*:443",
	})
	got := sink.events()
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	m := decodeCtx(t, got[0].ctx)
	for key, want := range map[string]string{
		"server": "8.8.*.*",
		"name":   "e***.com",
		"dst":    "203.0.*.*:443",
	} {
		if m[key] != want {
			t.Fatalf("%s = %v, want %q", key, m[key], want)
		}
	}
}
